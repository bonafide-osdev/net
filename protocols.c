//              ---- protocols.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "extra/diag.h"

#include "net.h"

static void print_mac(const char *what, const u8 mac[6]){
	printf("%s %02x:%02x:%02x:%02x:%02x:%02x ", what, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

// (all devices are for ethernet so far)
void protocol_new_packet(size_t id, void *data, size_t length){
	const net_ether *ether = data;
	if(length < sizeof(net_ether)){
		return;
	}
	switch(ntohs(ether->type)){
		default:
			printf("NET: on %u, a packet ", (unsigned)id + 1);
			print_mac("from", ether->src);
			print_mac("to", ether->dst);
			printf("(type = 0x%x)\n", ntohs(ether->type));
			break;
	}
}
