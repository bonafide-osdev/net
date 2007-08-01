//              ---- udp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement UDP here

#include "extra/diag.h"

#include "../net.h"

void new_udp_packet(size_t id, u32 sip, u32 dip, void *data, size_t length){
	const net_udp *udp = data;
	(void)id;
	if(length < sizeof(net_udp) || ntohs(udp->length) < sizeof(net_udp) || ntohs(udp->length) > length){
		printf("NET: UDP length mismatch\n");
		return;
	}
	length = ntohs(udp->length) - sizeof(net_udp);
	switch(ntohs(udp->dport)){
		default:
			printf("NET: cant handle UDP port %u yet (%u bytes for 0x%x, from 0x%x)\n", ntohs(udp->dport), (unsigned)length, (unsigned)dip, (unsigned)sip);
			break;
	}
}
