//              ---- udp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement UDP here

#include "stdlib.h"
#include "string.h"
#include "extra/diag.h"

#include "../net.h"

static bool checksum_ok(u32 sip, u32 dip, const net_udp *udp, size_t size){
	pseudo_ip *pip = malloc(sizeof(pseudo_ip) + size);
	if(pip == NULL){
		return false;
	}
	*pip = (pseudo_ip){ .sip = htonl(sip), .dip = htonl(dip), .proto = IP_TYPE_UDP, .length = htons(size) };
	memcpy(pip + 1, udp, size);
	bool ok = (onescomp(pip, sizeof(pseudo_ip) + size) == 0);
	free(pip);
	return ok;
}

void new_udp_packet(size_t id, u32 sip, u32 dip, void *data, size_t length){
	const net_udp *udp = data;
	if(length < sizeof(net_udp) || ntohs(udp->length) < sizeof(net_udp) || ntohs(udp->length) > length){
		printf("NET: UDP length mismatch\n");
		return;
	}
	length = ntohs(udp->length) - sizeof(net_udp);
	if(udp->checksum != 0 && !checksum_ok(sip, dip, udp, sizeof(net_udp) + length)){
		printf("NET: a UDP packet is damaged\n");
		return;
	}
	switch(ntohs(udp->dport)){
		case DHCP_PORT_CLIENT:
			new_dhcp_packet(id, sip, udp + 1, length);
			break;
		default:
			if(ports_new_packet(sip, ntohs(udp->sport), ntohs(udp->dport), udp + 1, length)){
				break;
			}
			printf("NET: nobody has UDP port %u (%u bytes for 0x%x, from 0x%x)\n", ntohs(udp->dport), (unsigned)length, (unsigned)dip, (unsigned)sip);
			break;
	}
}

bool udp_send_mesg(size_t id, const void *data, size_t length, u32 dip, u16 dport, u16 sport){
	const struct device *d = device_get(id);
	const size_t size = sizeof(net_udp) + length;
	pseudo_ip *pip = calloc(1, sizeof(pseudo_ip) + size);
	if(d == NULL || pip == NULL || size > 0xFFFF){
		free(pip);
		return false;
	}
	pip->sip = htonl(d->ip);
	pip->dip = htonl(dip);
	pip->proto = IP_TYPE_UDP;
	pip->length = htons(size);
	net_udp *udp = (net_udp *)(pip + 1);
	udp->sport = htons(sport); // which port is it from
	udp->dport = htons(dport); // wheres it going ?
	udp->length = htons(size);
	memcpy(udp + 1, data, length);
	udp->checksum = onescomp(pip, sizeof(pseudo_ip) + size);
	if(udp->checksum == 0){
		udp->checksum = 0xFFFF; // (0 is for not having one)
	}
	bool ok = send_ip_packet(id, udp, size, dip, IP_TYPE_UDP);
	free(pip);
	return ok;
}
