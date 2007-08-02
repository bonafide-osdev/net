//              ---- ip.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement IP(v4) here

#include "stdlib.h"
#include "string.h"
#include "extra/diag.h"

#include "../net.h"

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
		default:
			printf("NET: IP proto %u not known\n", packet->proto);
			break;
	}
}

#define IP_MAX (1500 - sizeof(net_ip)) // the most that fits in one packet

bool send_ip_packet(size_t id, const void *data, size_t length, u32 dip, u8 proto){
	static u16 ident = 0; // (each one's is different)
	u8 mac[6];
	if(length > IP_MAX || device_get(id) == NULL || !arp_find_ip(id, dip, mac)){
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
	packet->TTL = 32; // last a while
	packet->proto = proto;
	packet->src = htonl(device_get(id)->ip);
	packet->dst = htonl(dip);
	packet->HC = onescomp(packet, sizeof(net_ip));
	memcpy(packet + 1, data, length);
	bool ok = protocol_send_packet(id, packet, sizeof(net_ip) + length, mac, IP_PACKET);
	free(packet);
	return ok;
}
