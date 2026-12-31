// SPDX-License-Identifier: GPL-2.0
/*
 * Queue in front of the pacer: flow queueing (DRR) with CoDel.
 *
 * WireGuard preserves the inner flow hash on the encrypted packet, so a bulk
 * download and a game session through the same tunnel get separate queues here
 * even though nobody can look inside. Dropping happens before a packet gets a
 * number: the peer never sees a hole, and the inner sender gets the congestion
 * signal that loss repair would otherwise hide from it.
 */
#include <linux/hash.h>
#include "wg_tcp.h"

#define WGT_QUANTUM	1514

struct wgt_fqb {
	struct sk_buff_head q;
	struct list_head list;
	s32 deficit;
	u32 bytes;
	/* codel */
	u32 first_above, drop_next, count;
	bool dropping;
};

struct wgt_fq {
	struct list_head new, old;
	u32 len, bytes;
	struct wgt_fqb b[WGT_FQ_BUCKETS];
};

struct wgt_fq *wgt_fq_new(gfp_t gfp)
{
	struct wgt_fq *q = kzalloc(sizeof(*q), gfp);
	int i;

	if (!q)
		return NULL;
	INIT_LIST_HEAD(&q->new);
	INIT_LIST_HEAD(&q->old);
	for (i = 0; i < WGT_FQ_BUCKETS; i++) {
		__skb_queue_head_init(&q->b[i].q);
		INIT_LIST_HEAD(&q->b[i].list);
	}
	return q;
}

u32 wgt_fq_purge(struct wgt_fq *q)
{
	u32 n = q->len;
	int i;

	for (i = 0; i < WGT_FQ_BUCKETS; i++) {
		__skb_queue_purge(&q->b[i].q);
		list_del_init(&q->b[i].list);
		q->b[i].bytes = 0;
	}
	q->len = q->bytes = 0;
	return n;
}

void wgt_fq_free(struct wgt_fq *q)
{
	if (!q)
		return;
	wgt_fq_purge(q);
	kfree(q);
}

unsigned int wgt_fq_len(const struct wgt_fq *q)
{
	return q->len;
}

static struct sk_buff *wgt_fqb_pop(struct wgt_fq *q, struct wgt_fqb *b)
{
	struct sk_buff *skb = __skb_dequeue(&b->q);

	if (skb) {
		b->bytes -= skb->len;
		q->bytes -= skb->len;
		q->len--;
	}
	return skb;
}

/* Returns the number of packets dropped to respect the limit. */
u32 wgt_fq_enqueue(struct wgt_fq *q, struct sk_buff *skb, u32 limit)
{
	struct wgt_fqb *b = &q->b[hash_32(skb->hash, ilog2(WGT_FQ_BUCKETS))];
	u32 dropped = 0;

	__skb_queue_tail(&b->q, skb);
	b->bytes += skb->len;
	q->bytes += skb->len;
	q->len++;
	if (list_empty(&b->list)) {
		b->deficit = WGT_QUANTUM;
		list_add_tail(&b->list, &q->new);
	}
	while (unlikely(q->bytes > limit)) {	/* head drop from the fattest queue */
		struct wgt_fqb *fat = b;
		int i;

		for (i = 0; i < WGT_FQ_BUCKETS; i++)
			if (q->b[i].bytes > fat->bytes)
				fat = &q->b[i];
		kfree_skb(wgt_fqb_pop(q, fat));
		dropped++;
	}
	return dropped;
}

static u32 wgt_codel_next(u32 t, u32 interval, u32 count)
{
	return t + interval * 16 / max_t(u32, int_sqrt(count * 256), 1);
}

static bool wgt_codel_over(struct wgt_fqb *b, const struct sk_buff *skb, u32 now, u32 target, u32 interval)
{
	if (now - WGT_CB(skb)->enq_us < target || b->bytes <= WGT_QUANTUM) {
		b->first_above = 0;
		return false;
	}
	if (!b->first_above) {
		b->first_above = (now + interval) | 1;
		return false;
	}
	return !seq_lt(now, b->first_above);
}

static struct sk_buff *wgt_codel_pop(struct wgt_fq *q, struct wgt_fqb *b, u32 now, u32 target, u64 *drops)
{
	struct sk_buff *skb = wgt_fqb_pop(q, b);
	u32 interval = max(target * 5, 100000u);
	bool over;

	if (!skb) {
		b->dropping = false;
		return NULL;
	}
	over = wgt_codel_over(b, skb, now, target, interval);
	if (b->dropping) {
		if (!over) {
			b->dropping = false;
			return skb;
		}
		while (b->dropping && !seq_lt(now, b->drop_next)) {
			kfree_skb(skb);
			(*drops)++;
			b->count++;
			skb = wgt_fqb_pop(q, b);
			if (!skb || !wgt_codel_over(b, skb, now, target, interval))
				b->dropping = false;
			else
				b->drop_next = wgt_codel_next(b->drop_next, interval, b->count);
		}
	} else if (over) {
		kfree_skb(skb);
		(*drops)++;
		skb = wgt_fqb_pop(q, b);
		b->dropping = true;
		b->count = b->count > 2 && now - b->drop_next < 8 * interval ? b->count - 2 : 1;
		b->drop_next = wgt_codel_next(now, interval, b->count);
	}
	return skb;
}

struct sk_buff *wgt_fq_dequeue(struct wgt_fq *q, u32 now, u32 target, u64 *drops)
{
	struct list_head *head;
	struct sk_buff *skb;
	struct wgt_fqb *b;

	while (true) {
		head = !list_empty(&q->new) ? &q->new : &q->old;
		if (list_empty(head))
			return NULL;
		b = list_first_entry(head, struct wgt_fqb, list);
		if (b->deficit <= 0) {
			b->deficit += WGT_QUANTUM;
			list_move_tail(&b->list, &q->old);
			continue;
		}
		skb = wgt_codel_pop(q, b, now, target, drops);
		if (!skb) {
			if (head == &q->new && !list_empty(&q->old))
				list_move_tail(&b->list, &q->old);
			else
				list_del_init(&b->list);
			continue;
		}
		b->deficit -= skb->len;
		return skb;
	}
}
