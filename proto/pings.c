//              ---- pings.c ----
// this source code (making up part of the NET engine)
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// Pings that programs send (see net/ping.h)

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"

#include "../net.h"

#define MAX_EACH 16 // how many a program can be waiting for

struct ping {
	struct ping *next;
	cap_id owner;
	u32 uid; // what it calls it
	u32 ip;
	u16 ident, number;
	u32 size;
	u64 until;
	u64 start; // (in cycles)
};

static struct ping *pings = NULL;

static u8 pattern(size_t at){
	return at * 5 + 0x10;
}

static void finish(struct ping *ping, u32 status, u32 ttl){
	const net_ping_answer a = { .cycles = __builtin_ia32_rdtsc() - ping->start, .ttl = ttl };
	struct ping **p = &pings;
	while(*p != ping){
		p = &(*p)->next;
	}
	*p = ping->next;
	ports_answer(ping->owner, NET_PING, ping->uid, status, &a, sizeof(a));
	free(ping);
}

static void refuse(cap_id from, u32 uid, u32 status){
	const net_ping_answer a = { 0 };
	ports_answer(from, NET_PING, uid, status, &a, sizeof(a));
}

void pings_ask(cap_id from, const net_ping_ask *ask){
	static u16 number = 0;
	size_t id, count = 0;
	u32 ours;
	for(const struct ping *p = pings; p != NULL; p = p->next){
		count += (p->owner.id == from.id);
	}
	if(ask->size > NET_PING_MAX || ask->ip == 0 || ask->ip == IP_EVERYONE || count >= MAX_EACH){
		refuse(from, ask->uid, net_udp_error);
		return;
	}
	if(!find_way(ask->ip, &id, &ours)){
		refuse(from, ask->uid, net_udp_no_way);
		return;
	}
	const size_t length = sizeof(net_echo) + ask->size;
	struct ping *p = calloc(1, sizeof(struct ping));
	net_echo *echo = calloc(1, length);
	if(p == NULL || echo == NULL){
		free(p);
		free(echo);
		refuse(from, ask->uid, net_udp_error);
		return;
	}
	*p = (struct ping){ .next = pings, .owner = from, .uid = ask->uid, .ip = ask->ip, .number = ++number, .size = ask->size };
	p->start = __builtin_ia32_rdtsc();
	p->ident = p->start >> 6; // (so that someone who can't see it has to guess)
	get_time(&p->until);
	p->until += ask->wait;
	pings = p;
	echo->type = ICMP_ECHO;
	echo->ident = htons(p->ident);
	echo->number = htons(p->number);
	for(size_t i = 0; i < ask->size; i++){
		echo->data[i] = pattern(i);
	}
	echo->checksum = onescomp(echo, length);
	const bool sent = send_ip_from(id, ours, echo, length, ask->ip, IP_TYPE_ICMP);
	free(echo);
	if(!sent){
		finish(p, net_udp_error, 0);
	}
}

static struct ping *find(u32 ip, const net_echo *echo){
	struct ping *p = pings;
	while(p != NULL && (p->ip != ip || p->ident != ntohs(echo->ident) || p->number != ntohs(echo->number))){
		p = p->next;
	}
	return p;
}

void ping_answered(u32 sip, u32 ttl, const net_echo *echo, size_t length){
	struct ping *p = find(sip, echo);
	if(p == NULL || length != sizeof(net_echo) + p->size){
		return;
	}
	for(size_t i = 0; i < p->size; i++){
		if(echo->data[i] != pattern(i)){
			return;
		}
	}
	finish(p, net_udp_ok, ttl);
}

void ping_not_delivered(u32 ip, const net_echo *echo){
	struct ping *p = find(ip, echo);
	if(p != NULL){
		finish(p, net_udp_refused, 0);
	}
}

void pings_check(void){
	u64 now;
	get_time(&now);
	for(struct ping *p = pings, *next; p != NULL; p = next){
		next = p->next;
		if(now >= p->until){
			finish(p, net_udp_nothing, 0);
		}
	}
}

void pings_program_gone(cap_id program){
	struct ping **p = &pings;
	while(*p != NULL){
		struct ping *ping = *p;
		if(ping->owner.id == program.id){
			*p = ping->next;
			free(ping);
		}else{
			p = &ping->next;
		}
	}
}
