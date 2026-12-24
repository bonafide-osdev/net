//              ---- ping.c ----
// this source code (making up part of the NET engine's tools)
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// Is a computer there, and how long does it take to answer ?

#include "netdb.h"
#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "arpa/inet.h"
#include "sys/os.h"
#include "auth/auth.h"
#include "net/ping.h"

#define SIZE 56 // (how much data others' pings have)
#define PATIENCE 200 // (in 100ths of a second)

// How many cycles are in a millisecond ? (get_time only counts 100ths of a second)
static double find_speed(void)
{
	u64 start, now;
	get_time(&now);
	do {
		get_time(&start);
	} while (start == now);
	const u64 cycles = __builtin_ia32_rdtsc();
	do {
		get_time(&now);
	} while (now < start + 10);
	return (double)(__builtin_ia32_rdtsc() - cycles) / ((double)(now - start) * 10);
}

static int usage(void)
{
	printf("Usage: ping [-c COUNT] [-s SIZE] HOST\n");
	return 2;
}

static bool number(const char *text, unsigned long most, u32 *n)
{
	char *end;
	const unsigned long value = strtoul(text, &end, 10);
	*n = value;
	return end != text && *end == '\0' && value <= most;
}

int main(int argc, char **argv)
{
	u32 count = 4, size = SIZE, came = 0;
	const char *host = NULL;
	set_description("ping");
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
			if (!number(argv[++i], 1000000, &count) || count == 0)
				return usage();
		} else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
			if (!number(argv[++i], NET_PING_MAX, &size))
				return usage();
		} else if (host == NULL && argv[i][0] != '-') {
			host = argv[i];
		} else {
			return usage();
		}
	}
	if (host == NULL)
		return usage();
	if (!auth_init_connect()) {
		printf("There's no auth\n");
		return 2;
	}
	struct addrinfo *found;
	const struct addrinfo hints = { .ai_family = AF_INET };
	const int error = getaddrinfo(host, "0", &hints, &found);
	if (error != 0) {
		printf("%s: %s\n", host, gai_strerror(error));
		return 2;
	}
	const struct in_addr address = ((const struct sockaddr_in *)found->ai_addr)->sin_addr;
	freeaddrinfo(found);
	const double speed = find_speed();
	double least = 0, most = 0, total = 0;
	printf("Pinging %s (%s) with %u bytes\n", host, inet_ntoa(address), (unsigned)size);
	for (u32 i = 1; i <= count; i++) {
		net_ping_answer a;
		const int status = net_ping(ntohl(address.s_addr), size, PATIENCE, &a);
		if (status == net_udp_ok) {
			const double ms = (double)a.cycles / speed;
			came++;
			total += ms;
			least = (came == 1 || ms < least) ? ms : least;
			most = (ms > most) ? ms : most;
			printf("%u: %u bytes, ttl %u, %.2f ms\n", (unsigned)i, (unsigned)size, (unsigned)a.ttl, ms);
		} else {
			printf("%u: %s\n", (unsigned)i, (status == net_udp_nothing) ? "no answer" : (status == net_udp_refused) ? "it can't be reached"
				: (status == net_udp_no_way) ? "there's no network that goes there" : "it couldn't be sent");
		}
		if (i < count && status != net_udp_nothing)
			thread_sleep(1000);
	}
	printf("%u sent, %u answered (%u%% lost)\n", (unsigned)count, (unsigned)came, (unsigned)((u64)(count - came) * 100 / count));
	if (came > 0)
		printf("It took %.2f ms at least, %.2f on average and %.2f at most\n", least, total / came, most);
	return came == 0;
}
