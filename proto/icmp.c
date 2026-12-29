//              ---- icmp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement ICMP here: pings, and packets that couldn't get to where they were going

#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"

#include "../net.h"
#include "tcp.h"

#define MAX_ERRORS 10 // how many we send in a second (or someone could have us send a lot)

// Something that we sent (or its header, and at least 8 bytes of what's in it) didn't get there
void ip_not_delivered(const net_ip *packet, size_t length, u8 code, u32 mtu){
	const size_t header = packet->HL * 4;
	if(length < sizeof(net_ip) || packet->version != IP_VER || header < sizeof(net_ip) || length < header + ICMP_ERROR_DATA
			|| (ntohs(packet->FO) & IP_FO_OFFSET) != 0){
		return;
	}
	const void *inside = (const u8 *)packet + header;
	const u32 ours = ntohl(packet->src), theirs = ntohl(packet->dst);
	if(!is_ours(ours)){
		return; // (it wasn't us)
	}
	if(packet->proto == IP_TYPE_TCP){
		const net_tcp *tcp = inside; // (it could be only as far as seq)
		tcp_not_delivered(ours, ntohs(tcp->sport), theirs, ntohs(tcp->dport), ntohl(tcp->seq), code, mtu);
	}else if(packet->proto == IP_TYPE_UDP && code == ICMP_NO_PORT){
		const net_udp *udp = inside;
		ports_refused(ntohs(udp->sport), theirs, ntohs(udp->dport));
	}else if(packet->proto == IP_TYPE_ICMP){
		const net_echo *echo = inside;
		if(echo->type == ICMP_ECHO) ping_not_delivered(theirs, echo);
	}
}

void new_icmp_packet(size_t id, u32 sip, u32 dip, u32 ttl, void *data, size_t length){
	net_icmp *ni = data;
	if(length < sizeof(net_icmp) || onescomp(data, length) != 0){
		printf("NET: an ICMP packet is damaged\n");
		return;
	}
	if(ni->type == ICMP_UNREACHABLE && length >= sizeof(net_icmp_error) + sizeof(net_ip)){
		const net_icmp_error *e = data;
		ip_not_delivered((const net_ip *)(e + 1), length - sizeof(net_icmp_error), e->code, (e->code == ICMP_TOO_BIG) ? ntohs(e->mtu) : 0);
	}
	if(ni->type == ICMP_ECHO_REPLY && length >= sizeof(net_echo)){
		ping_answered(sip, ttl, data, length);
	}
	if(ni->type != ICMP_ECHO){
		return;
	}
	// The same goes back
	ni->type = ICMP_ECHO_REPLY;
	ni->checksum = 0;
	ni->checksum = onescomp(data, length);
	if(!send_ip_from(id, dip, data, length, sip, IP_TYPE_ICMP)){
		printf("NET: couldn't answer a ping\n");
	}
}

void icmp_send_unreachable(size_t id, const net_ip *packet, const void *inside, size_t length, u8 code){
	static u64 second = 0;
	static u32 count = 0;
	u64 now;
	get_time(&now);
	if(now / 100 != second){
		second = now / 100;
		count = 0;
	}
	if(count++ >= MAX_ERRORS){
		return;
	}
	struct __attribute__((__packed__)) {
		net_icmp_error error;
		u8 packet[MAX_IP_HEADER + ICMP_ERROR_DATA];
	} answer = { .error = { .type = ICMP_UNREACHABLE, .code = code } };
	const size_t header = packet->HL * 4, some = (length < ICMP_ERROR_DATA) ? length : ICMP_ERROR_DATA;
	const size_t size = sizeof(net_icmp_error) + header + some;
	memcpy(answer.packet, packet, header);
	memcpy(answer.packet + header, inside, some);
	answer.error.checksum = onescomp(&answer, size);
	send_ip_from(id, ntohl(packet->dst), &answer, size, ntohl(packet->src), IP_TYPE_ICMP);
}
