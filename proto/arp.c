//              ---- arp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement ARP here

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"

#include "../net.h"

// Whose IP address is it ? (There aren't many on a local network, so this is a list)
struct arp_resolve {
	size_t id; // the device that it's on
	u32 ip;
	u8 mac[6];
	u64 time; // when they last said so
	u64 asked; // when we last asked if it's still true
	struct arp_resolve *next;
};

static struct arp_resolve *arp_list = NULL;

// (in 100ths of a second)
#define OLD 3000 // ask again if they said so this long ago
#define TOO_OLD 4000 // and if there's no answer, it isn't true any more
#define ASK_EVERY 100

static struct arp_resolve *arp_find(size_t id, u32 ip){
	struct arp_resolve *ar = arp_list;
	while(ar != NULL && (ar->id != id || ar->ip != ip)){
		ar = ar->next;
	}
	return ar;
}

// Packets for addresses that we've asked about. (The next goes over the oldest)
#define MAX_WAITING 16
#define MAX_ASKED 3 // (once a second. Then nobody has it)

static struct waiting {
	size_t id;
	u32 ip;
	void *packet; // (NULL: there isn't one here)
	size_t length;
	u32 asked; // how many times
} waiting[MAX_WAITING];
static size_t next_waiting = 0;

// They've answered
static void send_waiting(const struct arp_resolve *ar){
	for(size_t i = 0; i < MAX_WAITING; i++){
		struct waiting *w = &waiting[(next_waiting + i) % MAX_WAITING]; // (the oldest first)
		if(w->packet != NULL && w->id == ar->id && w->ip == ar->ip){
			protocol_send_packet(w->id, w->packet, w->length, ar->mac, IP_PACKET);
			free(w->packet);
			w->packet = NULL;
		}
	}
}

// (new: they're talking to us, so we'll need it even if we didn't have it)
static void arp_update(size_t id, u32 ip, const u8 mac[6], bool new){
	if(ip == 0){
		return; // (they don't have one yet)
	}
	struct arp_resolve *ar = arp_find(id, ip);
	if(ar == NULL && !new){
		return;
	}
	if(ar == NULL){
		ar = calloc(1, sizeof(struct arp_resolve));
		if(ar == NULL){
			return;
		}
		ar->id = id;
		ar->ip = ip;
		ar->next = arp_list;
		arp_list = ar;
	}
	memcpy(ar->mac, mac, sizeof(ar->mac));
	get_time(&ar->time);
	send_waiting(ar);
}

static bool send_arp(size_t id, u16 op, const u8 mac[6], u32 ip);

bool arp_probe(size_t id, u32 ip){
	return send_arp(id, ARP_OP_REQ, NULL, ip); // (from nobody, if we don't have an address yet)
}

void new_arp_packet(size_t id, const void *data, size_t length){
	const net_arp_ip *packet = data;
	if(length < sizeof(net_arp_ip) || ntohs(packet->hard_type) != 1 || ntohs(packet->prot_type) != IP_PACKET
			|| packet->hard_size != 6 || packet->prot_size != 4){
		return; // (it's not about IP on ethernet)
	}
	u16 op = ntohs(packet->op);
	if(op != ARP_OP_REQ && op != ARP_OP_REPLY){
		printf("NET: didnt get what the arp packet (op = %x) was for\n", op);
		return;
	}
	const struct device *d = device_get(id);
	if(memcmp(packet->enet_sender, d->mac, sizeof(d->mac)) == 0){
		return; // (it's what we said)
	}
	const u32 sender = ntohl(packet->ip_sender);
	// (or they might be about to use the one that we might)
	link_local_taken(id, (sender != 0 || d->link_local) ? sender : ntohl(packet->ip_target));
	arp_update(id, sender, packet->enet_sender, d->ip != 0 && ntohl(packet->ip_target) == d->ip);
	if(op == ARP_OP_REQ && d->ip != 0 && ntohl(packet->ip_target) == d->ip){
		send_arp(id, ARP_OP_REPLY, packet->enet_sender, ntohl(packet->ip_sender));
	}
}

static bool send_arp(size_t id, u16 op, const u8 mac[6], u32 ip){
	static const u8 everyone[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
	const struct device *d = device_get(id);
	net_arp_ip packet = {
		.hard_type = htons(1),
		.prot_type = htons(IP_PACKET),
		.hard_size = 6,
		.prot_size = 4,
		.op = htons(op),
		.ip_sender = htonl(d->ip),
		.ip_target = htonl(ip),
	};
	memcpy(packet.enet_sender, d->mac, sizeof(packet.enet_sender));
	if(op == ARP_OP_REPLY){
		memcpy(packet.enet_target, mac, sizeof(packet.enet_target));
	}
	return protocol_send_packet(id, &packet, sizeof(packet), (op == ARP_OP_REPLY) ? mac : everyone, ARP_PACKET);
}

// Whose address is it ? false: we don't know, but have asked. ip changes to the gateway's if
// it's not on the local network
static bool arp_find_ip(size_t id, u32 *ip, u8 mac[6]){
	const struct device *d = device_get(id);
	if(*ip == IP_EVERYONE || (d->broadcast != 0 && *ip == d->broadcast)){
		memset(mac, 0xFF, 6);
		return true;
	}
	if(d->gateway != 0 && ((*ip ^ d->ip) & d->netmask) != 0){
		*ip = d->gateway;
	}
	struct arp_resolve *ar = arp_find(id, *ip);
	if(ar == NULL){
		send_arp(id, ARP_OP_REQ, NULL, *ip);
		return false;
	}
	u64 now;
	get_time(&now);
	if(now - ar->time >= OLD && now - ar->asked >= ASK_EVERY){ // (someone else could have it by now)
		ar->asked = now;
		send_arp(id, ARP_OP_REQ, NULL, *ip);
	}
	memcpy(mac, ar->mac, sizeof(ar->mac));
	return true;
}

// Is there one before this that's waiting for the same ?
static bool same_before(size_t which){
	for(size_t i = 0; i < which; i++){
		if(waiting[i].packet != NULL && waiting[i].id == waiting[which].id && waiting[i].ip == waiting[which].ip){
			return true;
		}
	}
	return false;
}

void arp_check(void){
	u64 now;
	get_time(&now);
	for(struct arp_resolve **p = &arp_list; *p != NULL;){
		struct arp_resolve *ar = *p;
		if(now - ar->time >= TOO_OLD){
			*p = ar->next;
			free(ar);
		}else{
			p = &ar->next;
		}
	}
	for(size_t i = 0; i < MAX_WAITING; i++){
		struct waiting *w = &waiting[i];
		if(w->packet != NULL && w->asked < MAX_ASKED && !same_before(i)){
			send_arp(w->id, ARP_OP_REQ, NULL, w->ip);
		}
	}
	for(size_t i = 0; i < MAX_WAITING; i++){
		struct waiting *w = &waiting[i];
		if(w->packet != NULL && ++w->asked > MAX_ASKED){
			void *packet = w->packet;
			w->packet = NULL; // (what's told could send another)
			ip_not_delivered(packet, w->length, ICMP_NO_HOST, 0);
			free(packet);
		}
	}
}

bool arp_send(size_t id, u32 ip, const void *packet, size_t length){
	u8 mac[6];
	if(arp_find_ip(id, &ip, mac)){
		return protocol_send_packet(id, packet, length, mac, IP_PACKET);
	}
	void *copy = malloc(length);
	if(copy == NULL){
		return false;
	}
	memcpy(copy, packet, length);
	struct waiting *w = &waiting[next_waiting];
	next_waiting = (next_waiting + 1) % MAX_WAITING;
	free(w->packet); // (if it's still there, nobody has answered for a while)
	*w = (struct waiting){ .id = id, .ip = ip, .packet = copy, .length = length, .asked = 1 };
	return true;
}
