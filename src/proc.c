// SPDX-License-Identifier: GPL-2.0
/* /proc/net/wg_tcp: one block per flow */
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/seq_file_net.h>
#include "wg_tcp.h"

static void wgt_show_flow(struct seq_file *m, struct wgt_flow *f)
{
	static const char * const st[] = { "?", "connecting", "established", "udp", "dead" };
	const struct wgt_cc *cc = &f->tx.cc;
	const struct wgt_stats *s = &f->st;

	if (f->key.family == NFPROTO_IPV4)
		seq_printf(m, "%pI4:%u -> %pI4:%u", &f->key.laddr.ip, ntohs(f->key.lport),
			   &f->key.raddr.ip, ntohs(f->key.rport));
	else
		seq_printf(m, "[%pI6c]:%u -> [%pI6c]:%u", &f->key.laddr.in6, ntohs(f->key.lport),
			   &f->key.raddr.in6, ntohs(f->key.rport));
	seq_printf(m, " %s%s mss %u connects %llu resets %llu\n", st[f->state], f->passive ? " passive" : "",
		   f->mss, s->connects, s->resets);
	if (f->state == WGT_UDP)
		return;
	seq_printf(m, "  path: rtt %u/%u/%u us (min/smoothed/var) qdelay %u jitter %u loss %u.%02u%% link %u.%02u%% bw %u KB/s pace %llu KB/s cwnd %u inflight %u %s%s%s\n",
		   cc->min_rtt, cc->srtt, cc->rttvar, wgt_cc_qdelay(cc), cc->owd_jitter, cc->loss * 100 / 65536, cc->loss * 10000 / 65536 % 100,
		   cc->link_loss * 100 / 65536, cc->link_loss * 10000 / 65536 % 100,
		   minmax_get(&cc->bw), div_u64(cc->rate, 1000), cc->cwnd, f->tx.sent - cc->sent_acked,
		   wgt_cc_mode(cc), cc->capped ? " capped" : "", cc->foreign ? " shared" : "");
	seq_printf(m, "  tx: data %llu parity %llu retx %llu acks %llu bytes %llu qdrop %llu tlp %llu queue %u window %u/%u\n",
		   s->tx_data, s->tx_parity, s->tx_retx, s->tx_ack, s->tx_bytes, s->q_drop, s->tlp,
		   f->tx.fq ? wgt_fq_len(f->tx.fq) : 0, f->tx.dn - f->tx.una, f->tx.cap);
	seq_printf(m, "  rx: data %llu parity %llu retx %llu acks %llu bytes %llu fixed %llu lost %llu dup %llu late %llu held %llu holding %u missing %u reorder %u us window %u gro %llu\n",
		   s->rx_data, s->rx_parity, s->rx_retx, s->rx_ack, s->rx_bytes, s->rx_fixed, s->rx_lost,
		   s->rx_dup, s->rx_late, s->rx_held, f->rx.nheld, f->rx.nmiss, f->rx.reo, f->rx.cap, s->rx_gro);
}

static int wgt_proc_show(struct seq_file *m, void *v)
{
	struct net *net = seq_file_single_net(m);
	struct wgt_flow *f;
	int i;

	seq_printf(m, "wg_tcp " WGT_VERSION " enabled %d kept %ld/%ld KB\n", wgt_pernet(net)->enabled,
		   max(atomic_long_read(&wgt_mem), 0l) >> 10, wgt_mem_max >> 10);
	rcu_read_lock();
	for (i = 0; i < 1 << WGT_HASH_BITS; i++)
		hlist_for_each_entry_rcu(f, &wgt_table[i], node)
			if (f->net == net)
				wgt_show_flow(m, f);
	rcu_read_unlock();
	return 0;
}

int wgt_proc_init(struct net *net)
{
	return proc_create_net_single("wg_tcp", 0444, net->proc_net, wgt_proc_show, NULL) ? 0 : -ENOMEM;
}

void wgt_proc_exit(struct net *net)
{
	remove_proc_entry("wg_tcp", net->proc_net);
}
