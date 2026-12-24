//              ---- tcp.h ----
// this source code (making up part of the NET engine)
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#ifndef tcp_h
#define tcp_h

#include "sys/types.h"

// tcp.c: TCP connections, whoever they're for. (sockets.c is what programs see)

struct tcp;

typedef enum {
	tcp_opening, // they haven't answered yet
	tcp_open,
	tcp_refused, // the rest are why it's over. There's nobody there
	tcp_unreachable, // there's no way to get there
	tcp_reset, // they gave up on it
	tcp_lost, // they didn't answer for too long
} tcp_status;

// (owner is given to tcp_news. NULL: there's no memory, or no way to get there)
struct tcp *tcp_connect(u32 ip, u16 port, void *owner);
// Have a port, which others can connect to. *in_use: is that why it couldn't ? (port 0: any that's free)
struct tcp *tcp_listen(u16 port, size_t max, void *owner, bool *in_use);
// The next one that somebody's connected to it, which is this owner's now (NULL: there isn't one)
struct tcp *tcp_accept(struct tcp *listener, void *owner);

tcp_status tcp_get_status(const struct tcp *t);
u16 tcp_our_port(const struct tcp *t);
void tcp_addresses(const struct tcp *t, u32 *our_ip, u32 *their_ip, u16 *their_port);

size_t tcp_write(struct tcp *t, const void *data, size_t length); // how much there was room for
size_t tcp_can_write(const struct tcp *t);
bool tcp_may_write(const struct tcp *t); // (even if there's no room now)
size_t tcp_read(struct tcp *t, void *to, size_t max); // (0: there's nothing, for now or for ever)
size_t tcp_can_read(const struct tcp *t);
bool tcp_read_all(const struct tcp *t); // is that for ever ? (They've said that there's no more)
bool tcp_waiting(const struct tcp *listener); // is there one to accept ?

void tcp_finish(struct tcp *t); // we won't write any more
void tcp_close(struct tcp *t); // and nobody wants it. (What's been written still gets there, if it can)

void tcp_check(void); // do what it's time for. (Something calls this ten times a second)
// Something that we sent didn't get there. (code is ICMP's)
void tcp_not_delivered(u32 our_ip, u16 our_port, u32 their_ip, u16 their_port, u32 seq, u8 code, u32 mtu);
void new_tcp_packet(size_t id, u32 sip, u32 dip, void *data, size_t length);

// (sockets.c) something has happened to one of these
void tcp_news(void *owner);

#endif
