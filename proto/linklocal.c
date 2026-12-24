//              ---- linklocal.c ----
// this source code (making up part of the NET engine)
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// An address for when there's no DHCP server (RFC 3927): it's any 169.254.x.y that nobody else has.
// We still look for a server, and what one gives us is used instead

#include "sys/os.h"
#include "extra/diag.h"

#include "../net.h"

#define SECOND 100
#define PATIENCE (8 * SECOND) // how long a DHCP server has to answer
#define PROBES 3 // how many times we ask if someone has it (one each second)
#define NETWORK 0xA9FE0000
#define NETMASK 0xFFFF0000

// Choose one to try. It's from the MAC address, so it's usually the same each time
static void choose(struct device *d){
	u32 n = d->mac[5] | d->mac[4] << 8 | d->mac[3] << 16;
	if(d->local.tries > 0){ // (or another card that chooses the same ones would do that again)
		u64 now;
		get_time(&now);
		n += (u32)now * (d->mac[0] + d->mac[1] + d->mac[2] + d->local.tries);
	}
	n *= 0x9E3779B1; // (so that similar ones aren't close)
	d->local.ip = NETWORK | (0x100 + (n >> 8) % 0xFE00); // (the first and last 256 aren't to be used)
	d->local.probes = 0;
}

void link_local_check(void){
	struct device *d;
	u64 now;
	get_time(&now);
	for(size_t id = 0; (d = device_get(id)) != NULL; id++){
		if(d->ip != 0 || d->dhcp.state != dhcp_sent_discover || now - d->dhcp.start < PATIENCE){
			if(!d->link_local){
				d->local.ip = 0; // (it isn't needed)
			}
			continue;
		}
		if(d->local.ip == 0){
			choose(d);
		}
		if(d->local.probes++ < PROBES){
			arp_probe(id, d->local.ip);
			continue;
		}
		d->link_local = true;
		d->ip = d->local.ip;
		d->netmask = NETMASK;
		d->broadcast = NETWORK | ~NETMASK;
		printf("NET: there's no DHCP server, so device %u's address is %u.%u.%u.%u\n", (unsigned)id + 1, (unsigned)(d->ip >> 24),
			(unsigned)(d->ip >> 16) & 0xFF, (unsigned)(d->ip >> 8) & 0xFF, (unsigned)d->ip & 0xFF);
		arp_probe(id, d->ip); // (so that everyone knows)
	}
}

void link_local_taken(size_t id, u32 ip){
	struct device *d = device_get(id);
	if(ip == 0 || d->local.ip != ip){
		return;
	}
	printf("NET: another computer has device %u's address\n", (unsigned)id + 1);
	if(d->link_local){
		d->link_local = false;
		d->ip = d->netmask = d->broadcast = 0;
	}
	d->local.tries++;
	choose(d);
}
