//              ---- icmp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement ICMP here

#include "extra/diag.h"

#include "../net.h"

void new_icmp_packet(size_t id, u32 sip, u32 dip, void *data, size_t length){
	net_icmp *ni = data;
	if(length < sizeof(net_icmp) || onescomp(data, length) != 0){
		printf("NET: an ICMP packet is damaged\n");
		return;
	}
	if(ni->type != ICMP_ECHO || dip == 0 || dip != device_get(id)->ip){
		return; // (only pings, and only ours)
	}
	// The same goes back
	ni->type = ICMP_ECHO_REPLY;
	ni->checksum = 0;
	ni->checksum = onescomp(data, length);
	if(!send_ip_packet(id, data, length, sip, IP_TYPE_ICMP)){
		printf("NET: couldn't answer a ping\n");
	}
}
