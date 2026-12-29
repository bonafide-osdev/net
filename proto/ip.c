//              ---- ip.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement IP(v4) here

#include "stdlib.h"
#include "string.h"
#include "extra/diag.h"

#include "../net.h"
#include "tcp.h"

#define IP_NOT_ONE 0xE0000000 // (from here, they're for groups of computers, or everyone, or aren't used)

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

void ip_deliver(size_t id, const net_ip *packet, void *inside, size_t length){
	const u32 sip = ntohl(packet->src), dip = ntohl(packet->dst);
	const bool only_us = is_ours(dip); // (or it's for everyone, which is only for UDP)
	switch(packet->proto){
		case IP_TYPE_ICMP:
			if(only_us) new_icmp_packet(id, sip, dip, packet->TTL, inside, length);
			break;
		case IP_TYPE_UDP:
			if(!new_udp_packet(id, sip, dip, inside, length) && only_us){
				icmp_send_unreachable(id, packet, inside, length, ICMP_NO_PORT);
			}
			break;
		case IP_TYPE_TCP:
			if(only_us) new_tcp_packet(id, sip, dip, inside, length);
			break;
		default:
			if(only_us) icmp_send_unreachable(id, packet, inside, length, ICMP_NO_PROTOCOL);
			break;
	}
}

static bool for_dhcp(const net_ip *packet, const void *inside, size_t length){
	const net_udp *udp = inside;
	return packet->proto == IP_TYPE_UDP && length >= sizeof(net_udp) && ntohs(udp->dport) == DHCP_PORT_CLIENT
		&& (ntohs(packet->FO) & (IP_FO_MORE | IP_FO_OFFSET)) == 0;
}

// Should we have a packet that came from a network ?
static bool for_us(size_t id, const net_ip *packet, const void *inside, size_t length){
	const struct device *d = device_get(id);
	const u32 sip = ntohl(packet->src), dip = ntohl(packet->dst);
	if(sip == 0 || sip >= IP_NOT_ONE || is_ours(sip) || dip >> 24 == 127){
		return false; // (nobody has those, or it's us. They're only pretending)
	}
	if(is_ours(dip) || dip == IP_EVERYONE || (d->ip != 0 && (dip == d->broadcast || dip == (d->ip | ~d->netmask)))){
		return true;
	}
	return for_dhcp(packet, inside, length); // (it can be to the address that we're going to have)
}

static void new_packet(size_t id, void *data, size_t length, bool from_us){
	const net_ip *packet = data;
	if(length < sizeof(net_ip) || packet->version != IP_VER){
		return;
	}
	size_t header = packet->HL * 4, total = ntohs(packet->TL);
	if(header < sizeof(net_ip) || total < header || total > length || onescomp(packet, header) != 0){
		printf("NET: an IP packet is damaged\n");
		return;
	}
	void *inside = (u8 *)data + header;
	length = total - header; // (ethernet makes short ones longer)
	if(!from_us && !for_us(id, packet, inside, length)){
		return;
	}
	if(ntohs(packet->FO) & (IP_FO_MORE | IP_FO_OFFSET)){
		new_ip_part(id, packet, inside, length);
	}else{
		ip_deliver(id, packet, inside, length);
	}
}

void new_ip_packet(size_t id, void *data, size_t length){
	new_packet(id, data, length, false);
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

#define IP_MAX (1500 - sizeof(net_ip)) // the most that fits in one packet (it's a multiple of 8, so parts can be this big)
#define IP_MOST (0xFFFF - sizeof(net_ip)) // the most that there can be, in parts
#define IP_ALWAYS (576 - sizeof(net_ip)) // (any network has to be able to have this much)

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
		new_packet(l->id, l->packet, l->length, true); // (which can add more)
		free(l);
	}
}

bool send_ip_packet(size_t id, const void *data, size_t length, u32 dip, u8 proto){
	const struct device *d = device_get(id);
	return d != NULL && send_ip_from(id, d->ip, data, length, dip, proto);
}

// (flags: FO, for this part)
static bool send_part(size_t id, u32 sip, const void *data, size_t length, u32 dip, u8 proto, u16 ident, u16 flags){
	net_ip *packet = calloc(1, sizeof(net_ip) + length);
	if(packet == NULL){
		return false;
	}
	packet->version = IP_VER;
	packet->HL = sizeof(net_ip) / 4;
	packet->TL = htons(sizeof(net_ip) + length);
	packet->ident = htons(ident);
	packet->FO = htons(flags);
	packet->TTL = 64; // last a while
	packet->proto = proto;
	packet->src = htonl(sip);
	packet->dst = htonl(dip);
	packet->HC = onescomp(packet, sizeof(net_ip));
	memcpy(packet + 1, data, length);
	const size_t total = sizeof(net_ip) + length;
	bool ok = is_ours(dip) ? send_local(id, packet, total) : arp_send(id, dip, packet, total);
	free(packet);
	return ok;
}

bool send_ip_from(size_t id, u32 sip, const void *data, size_t length, u32 dip, u8 proto){
	static u16 ident = 0; // (each one's is different)
	const bool to_us = is_ours(dip);
	if(length > IP_MOST || (device_get(id) == NULL && !to_us)){
		return false;
	}
	ident++;
	if(to_us || length <= IP_MAX){
		// (TCP finds out how much fits on the way, by not letting its packets be split up)
		const u16 flags = (proto == IP_TYPE_TCP && length > IP_ALWAYS) ? IP_FO_WHOLE : 0;
		return send_part(id, sip, data, length, dip, proto, ident, flags);
	}
	for(size_t at = 0; at < length; at += IP_MAX){
		const bool more = (length - at > IP_MAX);
		if(!send_part(id, sip, (const u8 *)data + at, more ? IP_MAX : length - at, dip, proto, ident, (more ? IP_FO_MORE : 0) | at / 8)){
			return false;
		}
	}
	return true;
}
