/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _WGT_COMPAT_H
#define _WGT_COMPAT_H

#include <linux/version.h>
#include <linux/hrtimer.h>
#include <linux/timer.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
#include <net/gso.h>
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
static inline void wgt_hrtimer_setup(struct hrtimer *t, enum hrtimer_restart (*fn)(struct hrtimer *),
				     clockid_t clk, enum hrtimer_mode mode)
{
	hrtimer_init(t, clk, mode);
	t->function = fn;
}
#else
#define wgt_hrtimer_setup hrtimer_setup
#endif

#ifndef timer_container_of
#define timer_container_of(var, t, field) container_of(t, typeof(*var), field)
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
#define timer_delete_sync del_timer_sync
#endif

/* The UDP socket lookup is only exported for these users; every distro kernel has one of them. */
#if IS_ENABLED(CONFIG_NF_TPROXY_IPV4) || IS_ENABLED(CONFIG_NF_SOCKET_IPV4)
#define WGT_HAVE_LOOKUP4 1
#endif
#if IS_ENABLED(CONFIG_NF_TPROXY_IPV6) || IS_ENABLED(CONFIG_NF_SOCKET_IPV6)
#define WGT_HAVE_LOOKUP6 1
#endif

#endif
