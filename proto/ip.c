//              ---- ip.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement IP(v4) here

#include "stdlib.h"
#include "string.h"
#include "extra/diag.h"

#include "../net.h"
#include "tcp.h"

u16 onescomp(const void *data, size_t length){
	const u8 *bytes = data;
	u32 sum = 0;
	for(size_t i = 0; i + 1 < length; i += 2){
		sum += bytes[i] | (bytes[i + 1] << 8);
	}
	if(length % 2 != 0){
		sum += bytes[length - 1];
	}
	while(sum >> 16){
		sum = (sum & 0xFFFF) + (sum >> 16);
	}
	return ~sum;
}

void new_ip_packet(size_t id, void *data, size_t length){
	const net_ip *packet = data;
	if(length < sizeof(net_ip) || packet->version != IP_VER){
		return;
	}
	size_t header = packet->HL * 4, total = ntohs(packet->TL);
	if(header < sizeof(net_ip) || total < header || total > length || onescomp(packet, header) != 0){
		printf("NET: an IP packet is damaged\n");
		return;
	}
	if(ntohs(packet->FO) & (IP_FO_MORE | IP_FO_OFFSET)){
		printf("NET: message is fragmented, discarding it\n");
		return;
	}
	u32 sip = ntohl(packet->src), dip = ntohl(packet->dst);
	void *inside = (u8 *)data + header;
	length = total - header; // (ethernet makes short ones longer)
	switch(packet->proto){
		case IP_TYPE_ICMP:
			new_icmp_packet(id, sip, dip, inside, length);
			break;
		case IP_TYPE_UDP:
			new_udp_packet(id, sip, dip, inside, length);
			break;
		case IP_TYPE_TCP:
			new_tcp_packet(id, sip, dip, inside, length);
			break;
		default:
			printf("NET: IP proto %u not known\n", packet->proto);
			break;
	}
}

bool is_ours(u32 ip){
	if(ip >> 24 == 127){
		return true;
	}
	const struct device *d;
	for(size_t i = 0; (d = device_get(i)) != NULL; i++){
		if(ip != 0 && d->ip == ip){
			return true;
		}
	}
	return false;
}

bool find_way(u32 ip, size_t *id, u32 *ours){
	const struct device *d;
	u32 unused;
	if(ours == NULL){
		ours = &unused;
	}
	*id = 0;
	*ours = ip;
	if(is_ours(ip)){
		return true;
	}
	for(size_t i = 0; (d = device_get(i)) != NULL; i++){
		if(d->ip != 0 && ((ip ^ d->ip) & d->netmask) == 0){
			*id = i;
			*ours = d->ip;
			return true;
		}
	}
	for(size_t i = 0; (d = device_get(i)) != NULL; i++){
		if(d->ip != 0 && d->gateway != 0){
			*id = i;
			*ours = d->ip;
			return true;
		}
	}
	return false;
}

#define IP_MAX (1500 - sizeof(net_ip)) // the most that fits in one packet

// What we've sent to ourselves. (It waits here, so that whoever sent it can finish first)
#define MAX_LOCAL 64
static struct local {
	struct local *next;
	size_t id;
	size_t length;
	u8 packet[];
} *local = NULL;
static size_t local_count = 0;

static bool send_local(size_t id, const void *packet, size_t length){
	struct local *l = (local_count < MAX_LOCAL) ? malloc(sizeof(struct local) + length) : NULL;
	if(l == NULL){
		return false;
	}
	*l = (struct local){ .id = id, .length = length };
	memcpy(l->packet, packet, length);
	struct local **last = &local;
	while(*last != NULL){
		last = &(*last)->next;
	}
	*last = l;
	local_count++;
	return true;
}

void ip_check(void){
	while(local != NULL){
		struct local *l = local;
		local = l->next;
		local_count--;
		new_ip_packet(l->id, l->packet, l->length); // (which can add more)
		free(l);
	}
}

bool send_ip_packet(size_t id, const void *data, size_t length, u32 dip, u8 proto){
	const struct device *d = device_get(id);
	return d != NULL && send_ip_from(id, d->ip, data, length, dip, proto);
}

bool send_ip_from(size_t id, u32 sip, const void *data, size_t length, u32 dip, u8 proto){
	static u16 ident = 0; // (each one's is different)
	const bool to_us = is_ours(dip);
	if(length > IP_MAX || (device_get(id) == NULL && !to_us)){
		return false;
	}
	net_ip *packet = calloc(1, sizeof(net_ip) + length);
	if(packet == NULL){
		return false;
	}
	packet->version = IP_VER;
	packet->HL = sizeof(net_ip) / 4;
	packet->TL = htons(sizeof(net_ip) + length);
	packet->ident = htons(ident++);
	packet->TTL = 64; // last a while
	packet->proto = proto;
	packet->src = htonl(sip);
	packet->dst = htonl(dip);
	packet->HC = onescomp(packet, sizeof(net_ip));
	memcpy(packet + 1, data, length);
	const size_t total = sizeof(net_ip) + length;
	bool ok = to_us ? send_local(id, packet, total) : arp_send(id, dip, packet, total);
	free(packet);
	return ok;
}
