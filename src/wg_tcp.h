/* SPDX-License-Identifier: GPL-2.0 */
/*
 * wg_tcp - carry WireGuard's UDP packets in a TCP-shaped, loss-repairing flow.
 */
#ifndef _WG_TCP_H
#define _WG_TCP_H

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/win_minmax.h>
#include <net/dst.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/tcp.h>
#include "compat.h"

#undef pr_fmt
#define pr_fmt(fmt) "wg_tcp: " fmt

#define WGT_VERSION	"0.1.0"
#define WGT_PROTO	1

/* ---- wire format ------------------------------------------------------- */

/*
 * Follows the 20 byte TCP header. For DATA the last 4 bytes stand in for the
 * first word of the WireGuard message (type + 3 zero bytes), so the cost over
 * the original message is only 8 bytes: with IPv4 the default WireGuard MTU of
 * 1420 still makes exactly 1500 byte packets.
 */
struct wgt_hdr {
	u8 kt;		/* WGT_K_*, DATA includes the WireGuard message type */
	u8 a;		/* DATA: position in FEC group or WGT_NOGRP; PARITY: row << 5 | size - 1 */
	u8 tn[3];	/* transmission number, unique per packet on the wire */
	u8 dn[3];	/* DATA: data number; PARITY: data number of group start */
	/*
	 * DATA: flags, sender's srtt (wgt_rtt_enc()), and the distance to the
	 * previous packet of the same inner flow: the receiver keeps order only
	 * along these chains, 0 means deliver at once.
	 * PARITY: coded struct wgt_coded of the group.
	 */
	u8 c[4];
} __packed;

/* What a parity packet restores besides the payload. */
struct wgt_coded {
	__be16 tl;		/* message type - 1 (2 bits), length (14 bits) */
	__be16 prev;
} __packed;

#define WGT_HLEN	((int)sizeof(struct wgt_hdr))
#define WGT_TYPELEN	4	/* first word of a WireGuard message */

#define WGT_K_DATA	0xd0	/* | message type 1..4 */
#define WGT_K_PARITY	0xe0
#define WGT_K_ACK	0xa0
#define WGT_K_HELLO	0xc0
#define WGT_K_FWD	0xf0
#define WGT_IS_DATA(kt)	((kt) > WGT_K_DATA && (kt) <= (WGT_K_DATA | 4))

#define WGT_NOGRP	0xff
#define WGT_MAX_LEN	0x3fff
#define WGT_F_RETX	0x01

struct wgt_ack {
	__be32 tn_max;		/* highest tn seen */
	__be32 pkts;		/* cumulative packets received (tn space) */
	__be32 bytes;		/* cumulative bytes received, see wgt_wire_len() */
	__be32 rx_us;		/* receiver clock when tn_max arrived */
	__be32 delay_us;	/* time from then to this ack */
	__be32 dn_next;		/* everything before was received or given up */
	__be32 fixed;		/* cumulative packets repaired by FEC */
	__be32 lost;		/* cumulative packets given up */
	__be16 reserved;
	__be16 n;
	struct wgt_range { __be32 dn; __be16 len; } __packed r[];
} __packed;

#define WGT_MAX_RANGES	128

struct wgt_hello {
	u8 version;
	u8 flags;
	__be16 mss;
	__be32 cid;		/* connection id, detects a restarted peer */
	__be32 ts;		/* sender clock, echoed for an RTT sample */
	__be32 ts_echo;
} __packed;

#define WGT_H_SEEN	0x01	/* I have your HELLO */
#define WGT_H_WANT	0x02	/* I do not know whether you have mine */

struct wgt_fwd {
	__be32 dn_una;		/* oldest data still available for repair */
} __packed;

/* ---- helpers ------------------------------------------------------------ */

static inline void put24(u8 *p, u32 v)
{
	p[0] = v >> 16;
	p[1] = v >> 8;
	p[2] = v;
}

static inline u32 get24(const u8 *p)
{
	return p[0] << 16 | p[1] << 8 | p[2];
}

/* recover the full number closest to ref */
static inline u32 expand24(u32 ref, u32 v)
{
	s32 d = (s32)((v - ref) << 8) >> 8;

	return ref + d;
}

/* srtt in one byte: 5 bit exponent, 3 bit mantissa */
static inline u8 wgt_rtt_enc(u32 us)
{
	int e = fls(us >> 3);

	return e << 3 | (e ? (us >> (e - 1)) & 7 : us & 7);
}

static inline u32 wgt_rtt_dec(u8 v)
{
	int e = v >> 3;

	return e ? (8u | (v & 7)) << (e - 1) : v & 7;
}

static inline bool seq_lt(u32 a, u32 b)
{
	return (s32)(a - b) < 0;
}

static inline u32 now_us(void)
{
	return div_u64(ktime_get_ns(), NSEC_PER_USEC);
}

/* for struct wgt_tx and struct wgt_rx */
#define wgt_clock(x) do {					\
	(x)->ns = ktime_get_ns();				\
	(x)->us = div_u64((x)->ns, NSEC_PER_USEC);		\
} while (0)

/* ---- FEC ---------------------------------------------------------------- */

#define WGT_KMAX	32
#define WGT_MMAX	8

void wgt_gf_init(void);
int wgt_gf_selftest(void);
void wgt_gf_rows(u8 *const *dst, const u8 *src, const u8 *c, int m, unsigned int len);
void wgt_gf_muladd(u8 *dst, const u8 *src, u8 c, unsigned int len);
u8 wgt_gf_coef(unsigned int row, unsigned int col);
int wgt_fec_parity(int k, u32 p, u32 target);
int wgt_gf_invert(u8 m[WGT_MMAX][WGT_MMAX], u8 inv[WGT_MMAX][WGT_MMAX], int n);

/* ---- flow ---------------------------------------------------------------- */

struct wgt_key {
	union nf_inet_addr laddr, raddr;
	__be16 lport, rport;
	u8 family;
};

enum { WGT_SYN = 1, WGT_ESTAB, WGT_UDP, WGT_DEAD };

struct wgt_stats {
	u64 tx_data, tx_parity, tx_retx, tx_ack, tx_bytes;
	u64 rx_data, rx_parity, rx_ack, rx_bytes;
	u64 rx_dup, rx_held, rx_fixed, rx_retx, rx_lost, rx_late;
	u64 rx_gro;
	u64 q_drop, connects, resets, tlp;
};

struct wgt_txslot {
	struct sk_buff *skb;	/* message without its type word */
	u32 t_tx;		/* last transmission */
	u32 tn;
	u16 prev;		/* chain, as in the header */
	u8 type;
	u8 nretx;
	bool queued;		/* sits in the retransmit fifo */
	bool dup;		/* ... for the second copy of a retransmission */
};

struct wgt_tnrec {
	u32 t_tx;
	u32 delivered;		/* cc.delivered when sent */
	u32 dtime;		/* cc.dtime when sent */
	u32 sent;		/* cumulative bytes including this packet */
	u32 atx;		/* cc.tx_acked when sent */
	u8 phase;		/* cc.mode when sent */
	bool app_limited;
};

/* minimum over the last one to two windows */
struct wgt_min {
	u32 cur, prev, at;
	bool valid;
};

struct wgt_cc {
	u32 srtt, rttvar, min_rtt;		/* us */
	struct wgt_min rtt_min;
	/* one-way delay to the peer; two unrelated clocks, only differences count */
	struct wgt_min owd_min;
	u32 owd_last, owd_jitter;

	u32 delivered, dtime;			/* peer's rx byte counter / clock */
	u32 tn_acked, tx_acked, sent_acked;	/* newest packet known to have arrived */
	u32 round, round_end;
	u32 r_low, r_samples, r_bw, r_bw_prev;	/* this round: lowest queueing delay, ..., best rate */
	u32 queue_rounds;

	struct minmax bw;			/* KB/s */
	u64 rate;				/* pacing, bytes/s, 0 = unpaced */
	u32 cwnd;				/* bytes */

	u8 mode;
	bool foreign;				/* the queue on the path is not ours */
	bool foreign_known;			/* ... has been examined in this phase */
	u32 test_at;
	bool capped;				/* running at a known rate limit */
	u32 cap_at, cap_us;
	u32 gain_up, bw_before;
	u32 ph_at, ph_low;			/* phase start, lowest queueing delay in it */
	u32 ph_n, ph_tx, ph_q;			/* first packet sent in DRAIN and the queue it met */

	u32 loss, link_loss, fast_loss;		/* 1/65536: all, the link's own, at full speed */
	u32 s_ref;				/* sending rate at which link_loss was known to hold */
	/* loss measurement window */
	u8 w_phase;
	u32 w_tn, w_pkts, w_bytes, w_rx, w_tx, w_sent, w_at;
};

#define WGT_FQ_BUCKETS	128

struct wgt_fq;

/*
 * Packets kept for repair, counted per flow and settled with the global
 * counter in larger steps.
 */
struct wgt_mem {
	long used, settled;
};

struct wgt_tx {
	spinlock_t lock;
	struct wgt_mem mem;
	u64 ns;				/* time, read once when the lock is taken */
	u32 us;
	u32 iss, snd_nxt;
	u32 tn, dn, una;
	u32 cap;
	struct wgt_txslot *slot;
	struct wgt_tnrec *rec;
	u32 *rtxq;
	u32 rtx_head, rtx_tail;
	u32 sent;			/* cumulative bytes */

	struct dst_entry *dst;
	u32 dst_cookie;
	u32 mark, priority;
	u16 ipid;

	struct sk_buff_head synq;	/* waiting for the TCP handshake */
	struct sk_buff_head parq;	/* parity waiting for the pacer */
	struct wgt_fq *fq;
	u64 pace_ns;			/* earliest next paced transmission */
	struct hrtimer timer;
	u64 timer_at;			/* 0: not armed */

	u32 t_last;			/* last DATA/PARITY transmission */
	u32 t_unacked;			/* first transmission since last ack */
	bool unacked;
	u8 tlp_cnt;

	/* FEC encoder */
	u8 *par[WGT_MMAX];
	u8 par_hdr[WGT_MMAX][4];
	u32 grp_base;
	u8 grp_n, grp_k, grp_m;
	/* parity needed per group size, for a sender with and without spare capacity */
	u8 fec_m[2][WGT_KMAX + 1];
	u32 fec_p;			/* loss rate that table was made for */
	u16 grp_len;
	u32 t_grp;			/* last packet added */
	u32 par_size;

	u32 chain[256];			/* last ordered dn per inner flow hash */
	u32 limited;			/* tn after which the sender ran dry, 0: it did not */

	struct wgt_cc cc;
};

enum { WGT_S_FREE, WGT_S_MISSING, WGT_S_HELD, WGT_S_DONE, WGT_S_GAVEUP };

#define WGT_NIL		0xffff

struct wgt_rxslot {
	struct sk_buff *skb;
	u32 t_miss, t_nack;
	u16 prev, next;		/* missing list, by slot index */
	u16 waiter;		/* the packet whose chain continues here, if it is waiting */
	u8 state, nacks;
};

struct wgt_grp {
	u32 base;
	u32 t_first;
	u32 got;		/* data bitmap */
	u16 pgot;		/* parity bitmap */
	u8 k;			/* 0: not known yet */
	bool used, done;
	u16 plen;
	u16 len[WGT_KMAX];
	struct wgt_coded hdr[WGT_KMAX];
	u8 *sym[WGT_KMAX];
	u8 *par[WGT_MMAX];
	u8 phdr[WGT_MMAX][4];
};

#define WGT_GRPS	32

struct wgt_rx {
	spinlock_t lock;
	struct wgt_mem mem;
	u64 ns;				/* time, read once when the lock is taken */
	u32 us;
	u32 rcv_nxt;		/* TCP level, written under lock, read anywhere */
	u32 tn_max, t_tn_max;
	u32 pkts, bytes;
	u32 next;		/* next dn to deliver */
	u32 high;		/* one past the highest dn seen */
	u32 cap;
	struct wgt_rxslot *slot;
	u16 miss_head, miss_tail;
	u32 nmiss;
	u32 nheld;
	u32 ack_pending;
	u32 t_ack;		/* first unacknowledged arrival */
	u32 reo;		/* observed reordering, us */
	u32 rtt;		/* peer supplied srtt, us */
	u32 fixed, lost;
	struct sk_buff_head ready;
	bool draining;
	struct hrtimer timer;
	u64 timer_at;
	struct wgt_grp *grp;
	u32 t_fec;		/* last parity arrival */
	u32 fec_lag;		/* how long a hole waits for its parity, us */
	bool fec_on;
	bool grown;
};

struct wgt_flow {
	struct hlist_node node;
	struct wgt_key key;
	struct net *net;
	refcount_t refs;
	struct rcu_head rcu;
	struct work_struct work;
	struct work_struct kill;
	struct timer_list maint;
	unsigned long flags;

	u8 state;
	bool pass_udp;		/* WG keeps using UDP until TCP is up */
	bool passive;
	u8 syn_tries;
	u32 t_syn;
	unsigned long last_tx, last_rx, rst_at, estab_at;
	u32 cid, peer_cid;
	bool hello_seen, hello_acked;
	u8 hello_tries;
	u32 peer_ts;
	u16 mss;		/* usable TCP payload on this path */
	void *wg;		/* identity of the owning wg_device, never dereferenced */

	struct wgt_tx tx;
	struct wgt_rx rx;
	struct wgt_stats st;
};

#define WGT_FL_GROW_TX	0
#define WGT_FL_GROW_RX	1
#define WGT_FL_MTU	2

struct wgt_skb_cb {
	union {		/* keeps codel happy with the first field */
		u32 enq_us;
		u32 ifindex;
	};
	u8 type;
	bool unordered;
};
#define WGT_CB(skb) ((struct wgt_skb_cb *)(skb)->cb)

/* params */
extern bool wgt_p_arq, wgt_p_ordered, wgt_p_classify, wgt_p_pace, wgt_p_auto_mtu;
extern int wgt_p_fec, wgt_p_fec_k, wgt_p_fec_flush_us, wgt_p_hold_ms, wgt_p_fastpass,
	   wgt_p_idle_s, wgt_p_window;
extern struct workqueue_struct *wgt_wq;
extern atomic_long_t wgt_mem;
extern long wgt_mem_max;

#define WGT_MEM_STEP	(128 * 1024)

static inline void wgt_mem_add(struct wgt_mem *m, long v)
{
	m->used += v;
	if (abs(m->used - m->settled) >= WGT_MEM_STEP || !m->used) {
		atomic_long_add(m->used - m->settled, &wgt_mem);
		m->settled = m->used;
	}
}

static inline bool wgt_mem_ok(void)
{
	return atomic_long_read(&wgt_mem) < wgt_mem_max;
}

/* main.c */
struct wgt_net {
	int enabled;
	__be16 port[8];		/* where we have seen a local WireGuard */
	u8 nport;
	struct ctl_table_header *ctl;
};
struct wgt_net *wgt_pernet(struct net *net);
void *wgt_sock_wg(const struct sock *sk);
bool wgt_port_is_wg(struct net *net, const struct wgt_key *k, struct net_device *dev, void **wg);
void wgt_clamp_mtu(void *wg, u16 mss);

/* flow.c */
extern struct hlist_head wgt_table[];
extern spinlock_t wgt_table_lock;
#define WGT_HASH_BITS 12
struct wgt_flow *wgt_flow_find(struct net *net, const struct wgt_key *k);
bool wgt_flow_sibling(struct net *net, const struct wgt_key *k);
struct wgt_flow *wgt_flow_new(struct net *net, const struct wgt_key *k, u8 state, bool pass_udp);
void wgt_flow_kill(struct wgt_flow *f, bool rst);
void wgt_flow_kill_all(struct net *net);
void wgt_flow_put(struct wgt_flow *f);
int wgt_flow_connect(struct wgt_flow *f, struct sk_buff_head *out);
void wgt_flow_established(struct wgt_flow *f, u32 rcv_nxt, struct sk_buff_head *out);
bool wgt_flow_reset_transport(struct wgt_flow *f);
struct wgt_flow *wgt_handshake_in(struct net *net, struct wgt_flow *f, const struct wgt_key *k,
				  struct sk_buff *skb, const struct tcphdr *th, unsigned int plen);
bool wgt_cookie_ok(struct net *net, const struct wgt_key *k, u32 isn);
void wgt_hello_in(struct wgt_flow *f, const struct wgt_hello *h, struct sk_buff_head *out);
extern atomic_t wgt_nflows;
void wgt_flow_init(void);

/* tx.c */
unsigned int wgt_tx(struct wgt_flow *f, struct sk_buff *skb, u8 type);
void wgt_xmit_list(struct net *net, struct sk_buff_head *q);
struct sk_buff *wgt_tcp_skb(struct net *net, const struct wgt_key *k, struct dst_entry *dst, u32 mark,
			    u8 flags, u32 seq, u32 ack, const void *opt, int optlen, const void *data, int len);
struct dst_entry *wgt_route(struct net *net, const struct wgt_key *k, u32 mark, int iif);
struct dst_entry *wgt_tx_dst(struct wgt_flow *f);
void wgt_tx_ctl(struct wgt_flow *f, u8 kind, const void *data, int len, struct sk_buff_head *out);
void wgt_tx_run(struct wgt_flow *f, struct sk_buff_head *out);
void wgt_tx_ack_in(struct wgt_flow *f, const struct wgt_ack *a, unsigned int len, struct sk_buff_head *out);
int wgt_tx_alloc(struct wgt_tx *tx);
void wgt_tx_free(struct wgt_tx *tx);
void wgt_tx_reset(struct wgt_tx *tx);
void wgt_tx_grow(struct wgt_flow *f);
void wgt_tx_init(struct wgt_flow *f);

/* fq.c */
struct wgt_fq *wgt_fq_new(gfp_t gfp);
void wgt_fq_free(struct wgt_fq *q);
u32 wgt_fq_purge(struct wgt_fq *q);
unsigned int wgt_fq_len(const struct wgt_fq *q);
u32 wgt_fq_enqueue(struct wgt_fq *q, struct sk_buff *skb, u32 limit);
struct sk_buff *wgt_fq_dequeue(struct wgt_fq *q, u32 now, u32 target, u64 *drops);

/* cc.c */
void wgt_cc_init(struct wgt_cc *cc);
void wgt_cc_idle(struct wgt_cc *cc);
void wgt_cc_rtt(struct wgt_cc *cc, u32 rtt, u32 now);
void wgt_cc_ack(struct wgt_cc *cc, const struct wgt_tnrec *rec, u32 tn, u32 bytes, u32 pkts, u32 rx_us,
		u32 inflight, u32 now);
u32 wgt_cc_qdelay(const struct wgt_cc *cc);
const char *wgt_cc_mode(const struct wgt_cc *cc);

/* rx.c */
unsigned int wgt_rx(struct wgt_flow *f, struct sk_buff *skb, int ihl, bool may_inline);
void wgt_reinject(struct net *net, struct sk_buff *skb);
int wgt_rx_alloc(struct wgt_rx *rx);
void wgt_rx_free(struct wgt_rx *rx);
void wgt_rx_reset(struct wgt_rx *rx);
void wgt_rx_grow(struct wgt_flow *f);
void wgt_rx_init(struct wgt_flow *f);
void wgt_learn_okfn(const struct sk_buff *skb, const struct nf_hook_state *state);

/* proc.c */
int wgt_proc_init(struct net *net);
void wgt_proc_exit(struct net *net);

/* What a segment occupies on an Ethernet; rates and windows count in this unit. */
static inline u32 wgt_wire_len(const struct wgt_flow *f, u32 plen)
{
	return plen + 20 + 14 + (f->key.family == NFPROTO_IPV6 ? 40 : 20);
}

#endif
