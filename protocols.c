//              ---- protocols.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "stdlib.h"
#include "string.h"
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
	void *inside = (u8 *)data + sizeof(net_ether);
	length -= sizeof(net_ether);
	switch(ntohs(ether->type)){
		case ARP_PACKET:
			new_arp_packet(id, inside, length);
			break;
		case IP_PACKET:
			new_ip_packet(id, inside, length);
			break;
		default:
			printf("NET: on %u, a packet ", (unsigned)id + 1);
			print_mac("from", ether->src);
			print_mac("to", ether->dst);
			printf("(type = 0x%x)\n", ntohs(ether->type));
			break;
	}
}

bool protocol_send_packet(size_t id, const void *data, size_t length, const u8 mac[6], u16 proto){
	const struct device *d = device_get(id);
	net_ether *ether = malloc(sizeof(net_ether) + length);
	if(d == NULL || ether == NULL){
		free(ether);
		return false;
	}
	memcpy(ether->dst, mac, sizeof(ether->dst));
	memcpy(ether->src, d->mac, sizeof(ether->src));
	ether->type = htons(proto);
	memcpy(ether + 1, data, length);
	bool ok = device_send_packet(id, ether, sizeof(net_ether) + length);
	free(ether);
	return ok;
}
