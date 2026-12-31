// SPDX-License-Identifier: GPL-2.0
/*
 * owdprobe - UDP one-way-delay / loss / reordering probe.
 *
 *   owdprobe recv <port> <idle-timeout-ms>          (prints one JSON object)
 *   owdprobe send <ip> <port> <pps> <size> <ms>
 *
 *   owdprobe serve <port> <bytes>                   (one TCP connection)
 *   owdprobe fetch <ip> <port>                      (prints bytes and ms)
 *
 * Blocking I/O only: busy waiting would stop the guest's virtual clock.
 * Both ends must share CLOCK_MONOTONIC (i.e. network namespaces on one kernel).
 */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct probe {
	uint32_t seq;
	uint32_t total;
	uint64_t ts;
};

static uint64_t now_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000000000ull + t.tv_nsec;
}

static int cmp(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return x < y ? -1 : x > y;
}

static int do_recv(int port, int idle_ms)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd = socket(AF_INET, SOCK_DGRAM, 0), buf = 16 << 20;
	uint32_t n = 0, cap = 1 << 16, reord = 0, dup = 0, total = 0, max_seq = 0;
	double *d = malloc(cap * sizeof(*d)), jit = 0, prev = -1;
	uint8_t *seen = NULL;
	struct pollfd p = { .fd = fd, .events = POLLIN };
	char pkt[65536];

	setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &buf, sizeof(buf));
	if (bind(fd, (void *)&a, sizeof(a)))
		return perror("bind"), 1;
	while (poll(&p, 1, idle_ms) > 0) {
		struct probe *h = (void *)pkt;
		uint64_t t;

		if (recv(fd, pkt, sizeof(pkt), 0) < (ssize_t)sizeof(*h))
			continue;
		t = now_ns();
		total = h->total;
		if (!seen)
			seen = calloc(total + 1, 1);
		if (h->seq >= total)
			continue;
		if (seen[h->seq]) {
			dup++;
			continue;
		}
		seen[h->seq] = 1;
		if (n && h->seq < max_seq)
			reord++;
		else
			max_seq = h->seq;
		if (n == cap)
			d = realloc(d, (cap *= 2) * sizeof(*d));
		d[n] = (t - h->ts) / 1e6;
		if (prev >= 0)
			jit += ((d[n] > prev ? d[n] - prev : prev - d[n]) - jit) / 16;
		prev = d[n++];
	}
	if (!n) {
		printf("{\"sent\":%u,\"recv\":0,\"loss_pct\":100.0}\n", total);
		return 0;
	}
	qsort(d, n, sizeof(*d), cmp);
	printf("{\"sent\":%u,\"recv\":%u,\"loss_pct\":%.3f,\"reorder\":%u,\"dup\":%u,"
	       "\"min\":%.3f,\"p50\":%.3f,\"p95\":%.3f,\"p99\":%.3f,\"p999\":%.3f,"
	       "\"max\":%.3f,\"jitter\":%.3f}\n",
	       total, n, 100.0 * (total - n) / total, reord, dup, d[0], d[n / 2],
	       d[(uint64_t)n * 95 / 100], d[(uint64_t)n * 99 / 100],
	       d[(uint64_t)n * 999 / 1000], d[n - 1], jit);
	return 0;
}

static int do_send(const char *ip, int port, double pps, int size, int ms)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	uint32_t i, total = pps * ms / 1000;
	uint64_t start = now_ns(), gap = 1e9 / pps;
	char *pkt = calloc(1, size < (int)sizeof(struct probe) ? (int)sizeof(struct probe) : size);

	inet_pton(AF_INET, ip, &a.sin_addr);
	for (i = 0; i < total; i++) {
		struct probe *h = (void *)pkt;
		uint64_t at = start + i * gap;
		struct timespec t = { at / 1000000000, at % 1000000000 };

		while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL) == EINTR)
			;
		h->seq = i;
		h->total = total;
		h->ts = now_ns();
		sendto(fd, pkt, size, 0, (void *)&a, sizeof(a));
	}
	return 0;
}

static int do_serve(int port, long bytes)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1, s;
	static char buf[65536];

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(fd, (void *)&a, sizeof(a)) || listen(fd, 1))
		return perror("listen"), 1;
	s = accept(fd, NULL, NULL);
	while (bytes > 0) {
		ssize_t n = write(s, buf, bytes < (long)sizeof(buf) ? bytes : (long)sizeof(buf));

		if (n <= 0)
			return 1;
		bytes -= n;
	}
	shutdown(s, SHUT_WR);
	while (read(s, buf, sizeof(buf)) > 0)
		;
	return 0;
}

static int do_fetch(const char *ip, int port)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	static char buf[65536];
	uint64_t t = now_ns();
	long total = 0;
	ssize_t n;

	inet_pton(AF_INET, ip, &a.sin_addr);
	if (connect(fd, (void *)&a, sizeof(a)))
		return perror("connect"), 1;
	while ((n = read(fd, buf, sizeof(buf))) > 0)
		total += n;
	printf("%ld %.3f\n", total, (now_ns() - t) / 1e6);
	return 0;
}

int main(int c, char **v)
{
	if (c == 4 && !strcmp(v[1], "serve"))
		return do_serve(atoi(v[2]), atol(v[3]));
	if (c == 4 && !strcmp(v[1], "fetch"))
		return do_fetch(v[2], atoi(v[3]));
	if (c == 4 && !strcmp(v[1], "recv"))
		return do_recv(atoi(v[2]), atoi(v[3]));
	if (c == 7 && !strcmp(v[1], "send"))
		return do_send(v[2], atoi(v[3]), atof(v[4]), atoi(v[5]), atoi(v[6]));
	fprintf(stderr, "usage: owdprobe recv <port> <idle-ms> | send <ip> <port> <pps> <size> <ms>\n");
	return 2;
}
