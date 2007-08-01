//              ---- arp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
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
	struct arp_resolve *next;
};

static struct arp_resolve *arp_list = NULL;

static struct arp_resolve *arp_find(size_t id, u32 ip){
	struct arp_resolve *ar = arp_list;
	while(ar != NULL && (ar->id != id || ar->ip != ip)){
		ar = ar->next;
	}
	return ar;
}

static void arp_update(size_t id, u32 ip, const u8 mac[6]){
	if(ip == 0){
		return; // (they don't have one yet)
	}
	struct arp_resolve *ar = arp_find(id, ip);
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
	arp_update(id, ntohl(packet->ip_sender), packet->enet_sender);
}
