//              ---- parts.c ----
// this source code (making up part of the NET engine)
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// IP packets that were too big for a network come in parts (RFC 791 calls them fragments).
// They're put back together here, whatever order they come in

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"

#include "../net.h"

#define PATIENCE 3000 // how long to wait for all of one (in 100ths of a second)
#define MAX_UNFINISHED 16 // (then the oldest is given up on)
#define MAX_MEMORY 0x40000 // (the same, for how much they use)
#define MAX_INSIDE (0xFFFF - sizeof(net_ip))
#define UNIT 8 // (where a part goes is always a multiple of this)

struct unfinished {
	struct unfinished *next; // (the newest is first)
	u32 src, dst; // (as they are in the packet. All of these are what says which it is)
	u16 ident;
	u8 proto;
	size_t device;
	u64 until;
	u8 header[MAX_IP_HEADER]; // the first part's
	size_t have; // how many bytes have come
	size_t total; // how many there are (0: we don't know, as we haven't had the last part)
	size_t top; // the end of the furthest
	size_t room; // how much data has
	u8 *data;
	u8 got[MAX_INSIDE / UNIT / 8 + 1]; // which units have come (a bit for each)
};

static struct unfinished *all = NULL;

static void discard(struct unfinished *u){
	struct unfinished **p = &all;
	while(*p != u){
		p = &(*p)->next;
	}
	*p = u->next;
	free(u->data);
	free(u);
}

static struct unfinished *find(size_t id, const net_ip *packet){
	struct unfinished *u = all;
	while(u != NULL && (u->device != id || u->src != packet->src || u->dst != packet->dst || u->ident != packet->ident || u->proto != packet->proto)){
		u = u->next;
	}
	return u;
}

static struct unfinished *start(size_t id, const net_ip *packet){
	struct unfinished *u = calloc(1, sizeof(struct unfinished));
	if(u == NULL){
		return NULL;
	}
	u->src = packet->src;
	u->dst = packet->dst;
	u->ident = packet->ident;
	u->proto = packet->proto;
	u->device = id;
	get_time(&u->until);
	u->until += PATIENCE;
	u->next = all;
	all = u;
	return u;
}

// Give up on old ones, so that there aren't too many. (Never the newest)
static void make_room(void){
	size_t count = 0, memory = 0;
	for(struct unfinished *u = all, *next; u != NULL; u = next){
		next = u->next;
		count++;
		memory += u->room;
		if(u != all && (count > MAX_UNFINISHED || memory > MAX_MEMORY)){
			memory -= u->room;
			count--;
			discard(u);
		}
	}
}

// How many of these units have come already ?
static size_t count_units(const struct unfinished *u, size_t from, size_t to){
	size_t count = 0;
	for(size_t i = from; i < to; i++){
		count += (u->got[i / 8] >> (i % 8)) & 1;
	}
	return count;
}

static bool grow(struct unfinished *u, size_t size){
	if(size > u->room){
		u8 *data = realloc(u->data, size);
		if(data == NULL){
			return false;
		}
		u->data = data;
		u->room = size;
	}
	return true;
}

void new_ip_part(size_t id, const net_ip *packet, const void *inside, size_t length){
	const size_t from = (ntohs(packet->FO) & IP_FO_OFFSET) * UNIT, to = from + length;
	const bool more = (ntohs(packet->FO) & IP_FO_MORE) != 0;
	if(length == 0 || (more && length % UNIT != 0) || to > MAX_INSIDE){
		return;
	}
	struct unfinished *u = find(id, packet);
	if(u == NULL){
		u = start(id, packet);
		if(u == NULL){
			return;
		}
	}
	const size_t first = from / UNIT, last = (to + UNIT - 1) / UNIT, had = count_units(u, first, last);
	if(had == last - first){
		return; // (it's come twice, which can happen)
	}
	// Nothing honest makes parts that overlap, or that go past the end
	if(had > 0 || (u->total != 0 && (to > u->total || !more)) || (!more && u->top > to) || !grow(u, to)){
		discard(u);
		return;
	}
	memcpy(u->data + from, inside, length);
	for(size_t i = first; i < last; i++){
		u->got[i / 8] |= 1 << (i % 8);
	}
	u->have += length;
	if(to > u->top) u->top = to;
	if(!more) u->total = to;
	if(from == 0) memcpy(u->header, packet, packet->HL * 4);
	if(u->have == u->total){
		ip_deliver(id, (const net_ip *)u->header, u->data, u->total);
		discard(u);
		return;
	}
	make_room();
}

void ip_parts_check(void){
	u64 now;
	get_time(&now);
	for(struct unfinished *u = all, *next; u != NULL; u = next){
		next = u->next;
		if(now >= u->until){
			discard(u);
		}
	}
}
