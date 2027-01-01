/* SPDX-License-Identifier: GPL-2.0 */
/* The border between shim.c and the Rust core. Keep in step with core/src/sys.rs. */
#ifndef _WGT_SHIM_H
#define _WGT_SHIM_H

#undef pr_fmt
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/skbuff.h>
#include "compat.h"

#define WGT_VERSION	"0.2.0"
/* TCP header and shim header */
#define WGT_EXTRA	(20 + 12)

struct net;
struct dst_entry;
struct wgt_kflow;

struct wgt_params {
	u32 arq, ordered, fec, pace, classify, hold_ms, fastpass, auto_mtu, idle, window, gso, aggressive;
};

struct wgt_layout {
	u16 next, len, data_len, data, head, cb, hash, truesize, mark, priority, dst;
};

struct wgt_key {
	union nf_inet_addr laddr, raddr;
	__be16 lport, rport;
	u8 family, pad[3];
};

struct wgt_tx_stats {
	u64 data, parity, retx, acks, bytes, batched, dropped, probes, connects, resets;
};

struct wgt_rx_stats {
	u64 data, parity, retx, acks, bytes, fixed, lost, dup, late, held, merged;
};

struct wgt_report {
	struct wgt_key key;
	u32 state, passive, mss, min_rtt, srtt, rttvar, qdelay, jitter, loss, link_loss, bw, cwnd, inflight, mode,
	    capped, queue, tx_window, tx_cap, held, missing, reorder, rx_cap;
	u64 rate;
	struct wgt_tx_stats tx;
	struct wgt_rx_stats rx;
};

/* ---- shim.c, called from Rust ---- */

extern const struct wgt_layout wgt_layout;
extern struct wgt_params wgt_params;
extern s64 wgt_mem_max;

void k_panic(u32 line) __noreturn;
void *k_zalloc(size_t n, int sleep);
void *k_alloc(size_t n);
void k_free(void *p);
u64 k_ktime(void);
u32 k_random(void);
u64 k_siphash(const void *p, size_t n);
int k_fpu_begin(void);
void k_fpu_end(void);
int k_ratelimit(void);

void k_skb_free(struct sk_buff *skb);
void k_skb_drop(struct sk_buff *skb);
struct sk_buff *k_skb_alloc(u32 head, u32 len);
void k_skb_trim(struct sk_buff *skb, u32 len);
struct sk_buff *k_skb_share(struct sk_buff *skb);
void k_skb_retire(struct sk_buff *skb);
int k_skb_tx_prepare(struct sk_buff *skb);
void k_skb_tx_finish(struct sk_buff *skb, int v4, struct dst_entry *dst, u32 mark, u32 prio);
struct sk_buff *k_gso_build(struct sk_buff *list, u32 n, u32 mss, const void *hdr, u32 hlen, int v4,
			    struct dst_entry *dst, u32 mark, u32 prio);
void k_xmit(struct net *net, struct sk_buff *skb);
int k_skb_writable(struct sk_buff *skb, u32 n);
int k_skb_linearize(struct sk_buff *skb);
int k_skb_copy(const struct sk_buff *skb, u32 off, void *to, u32 n);
void k_skb_rx_finish(struct sk_buff *skb, int v4, int built);
int k_csum_ok(struct sk_buff *skb, int v4, u32 ihl);
void k_reinject(struct net *net, struct sk_buff *skb, int ifindex);

struct dst_entry *k_route(struct net *net, const struct wgt_key *k, u32 mark, int iif);
struct dst_entry *k_dst_learn(struct sk_buff *skb, u32 *cookie);
int k_dst_valid(struct dst_entry *dst, u32 cookie);
void k_dst_release(struct dst_entry *dst);
void k_dst_info(struct dst_entry *dst, u32 *mtu, u32 *room);

struct wgt_kflow *k_flow_new(void *rs);
void k_flow_free(struct wgt_kflow *f);
void k_lock(struct wgt_kflow *f, u32 which);
void k_unlock(struct wgt_kflow *f, u32 which);
void k_arm(struct wgt_kflow *f, u32 which, u64 at);
void k_maint(struct wgt_kflow *f, u32 ms);
void k_work(struct wgt_kflow *f);
void k_kill(struct wgt_kflow *f);
void k_table_lock(void);
void k_table_unlock(void);

int k_enabled(struct net *net);
u32 k_net_id(struct net *net);
int k_any_wg(void);
int k_port_known(struct net *net, __be16 port);
int k_port_is_wg(struct net *net, const struct wgt_key *k, int ifindex);
void k_clamp_mtu(void *wg, u32 mss);
void k_version_mismatch(u32 theirs);
void k_report(void *seq, const struct wgt_report *r);

#ifdef CONFIG_UML
void *wgt_memcpy(void *d, const void *s, size_t n);
void *wgt_memmove(void *d, const void *s, size_t n);
void *wgt_memset(void *d, int c, size_t n);
int wgt_memcmp(const void *a, const void *b, size_t n);
int wgt_bcmp(const void *a, const void *b, size_t n);
#endif

/* ---- core/src/entry.rs, called from C ---- */

void wgt_rs_init(void);
int wgt_rs_out(struct net *net, struct sk_buff *skb, void *wg, int v4);
int wgt_rs_in(struct net *net, struct sk_buff *skb, int v4, u32 ihl, int ifindex, u32 gso);
void wgt_rs_tx_timer(void *f);
void wgt_rs_rx_timer(void *f);
void wgt_rs_maint(void *f);
void wgt_rs_work(void *f);
void wgt_rs_free(void *f);
void wgt_rs_kill_all(struct net *net);
u32 wgt_rs_flows(void);
u64 wgt_rs_kept(void);
void wgt_rs_show(struct seq_file *m, struct net *net);

#endif
