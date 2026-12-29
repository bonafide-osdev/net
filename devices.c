//              ---- devices.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"
#include "devmgr/devmgr.h"

#include "net.h"

static struct device **devices;
static size_t device_count = 0;

struct device *device_get(size_t id){
	return (id < device_count) ? devices[id] : NULL;
}

static bool tell_driver(size_t id){
	const struct device *d = devices[id];
	net_ident ni = {
		.header = { NET_IDENT_DEVICE, sizeof(ni) - sizeof(net_packet) },
		.netid = id + 1,
		.drivid = d->drivid,
	};
	memcpy(ni.mac, d->mac, sizeof(ni.mac));
	return ipc_reply(d->cap, &ni, sizeof(ni), NULL, 0);
}

bool device_add(cap_id driver, u32 drivid, const u8 mac[6]){
	const u32 driver_id = devmgr_driver_id(driver);
	for(size_t i = 0; i < device_count; i++){
		struct device *old = devices[i];
		if(old->cap.id == CAP_ALL && old->driver_id == driver_id && memcmp(old->mac, mac, sizeof(old->mac)) == 0){
			// (it's on the same network, so it has the same address)
			printf("NET: device %u is back\n", (unsigned)i + 1);
			old->cap = driver;
			old->drivid = drivid;
			old->lost = false;
			return tell_driver(i);
		}
	}
	struct device *d = calloc(1, sizeof(struct device));
	struct device **t = realloc(devices, sizeof(struct device *) * (device_count + 1));
	if(t != NULL){
		devices = t;
	}
	if(d == NULL || t == NULL){
		free(d);
		return false;
	}
	d->cap = driver;
	d->driver_id = driver_id;
	d->drivid = drivid;
	memcpy(d->mac, mac, sizeof(d->mac));
	devices[device_count++] = d;
	printf("NET: added device %u with mac %02x:%02x:%02x:%02x:%02x:%02x\n", (unsigned)device_count, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	return tell_driver(device_count - 1) && dhcp_start(device_count - 1);
}

void device_driver_gone(cap_id driver){
	for(size_t i = 0; i < device_count; i++){
		if(devices[i]->cap.id == driver.id){
			printf("NET: device %u is waiting for its driver\n", (unsigned)i + 1);
			devices[i]->cap.id = CAP_ALL;
		}
	}
	devmgr_forget_driver(driver);
}

void device_driver_lost(u32 driver_id){
	for(size_t i = 0; i < device_count; i++){
		devices[i]->lost = devices[i]->lost || devices[i]->driver_id == driver_id;
	}
}

bool device_send_packet(size_t id, const void *data, size_t length){
	const struct device *d = device_get(id);
	if(d == NULL || d->lost || length > NET_MAX_PACKET){
		return false;
	}
	if(d->cap.id == CAP_ALL){
		return true; // (it's lost, as one can be anywhere. Whoever needs an answer sends it again)
	}
	net_data *nd = malloc(sizeof(net_data) + length);
	if(nd == NULL){
		return false;
	}
	nd->header.type = NET_PACKET_SEND;
	nd->header.data_length = sizeof(net_data) - sizeof(net_packet) + length;
	nd->id = d->drivid;
	nd->length = length;
	memcpy(nd->data, data, length);
	bool ok = ipc_reply(d->cap, nd, sizeof(net_data) + length, NULL, 0);
	free(nd);
	return ok;
}

void device_recv_packet(cap_id from, const net_data *nd){
	const struct device *d = device_get(nd->id - 1);
	if(d == NULL || d->cap.id != from.id){
		printf("NET: a packet from a device that isn't theirs\n");
		return;
	}
	protocol_new_packet(nd->id - 1, (void *)nd->data, nd->length);
}

void device_ask(cap_id from, const net_udp_ask *ask){
	const struct device *d = device_get(ask->port);
	net_device_info info = { 0 };
	if(d != NULL){
		info = (net_device_info){
			.ip = d->ip,
			.netmask = d->netmask,
			.gateway = d->gateway,
			.dns = (d->dns_by_hand != 0) ? d->dns_by_hand : d->dns,
			.link_local = d->link_local,
			.by_hand = d->by_hand,
		};
		memcpy(info.mac, d->mac, sizeof(info.mac));
	}
	ports_answer(from, NET_DEVICE_INFO, ask->uid, (d != NULL) ? net_udp_ok : net_udp_nothing, &info, sizeof(info));
}

// Can a computer have this address ?
static bool is_usable(u32 ip){
	const u32 first = ip >> 24;
	return first != 0 && first != 127 && first < 224; // (from there, they're for many computers or nobody)
}

static bool is_address_ok(const net_device_set *s){
	const u32 others = ~s->netmask; // (which part is each computer's)
	if(!is_usable(s->ip) || s->netmask == 0 || (others & (others + 1)) != 0){
		return false;
	}
	if(others > 1 && ((s->ip & others) == 0 || (s->ip & others) == others)){
		return false; // (it's the network's, or everyone's)
	}
	return s->gateway == 0 || (is_usable(s->gateway) && s->gateway != s->ip && ((s->gateway ^ s->ip) & s->netmask) == 0);
}

// Forget its address, however it got it
static void forget_address(struct device *d){
	memset(&d->dhcp, 0, sizeof(d->dhcp));
	d->dhcp.lease = ~(u64)0; // (one that's by hand never ends)
	d->local.ip = 0;
	d->link_local = d->by_hand = false;
	d->ip = d->netmask = d->gateway = d->broadcast = d->dns = d->dns_by_hand = 0;
}

static u32 change(size_t id, const net_device_set *s){
	struct device *d = device_get(id);
	if(d == NULL){
		return net_udp_nothing;
	}
	if(s->dns != 0 && !is_usable(s->dns) && s->dns >> 24 != 127){ // (it could be on this computer)
		return net_udp_error;
	}
	switch(s->what){
		case net_set_auto:
			forget_address(d);
			return dhcp_start(id) ? net_udp_ok : net_udp_error;
		case net_set_address:
			if(!is_address_ok(s)){
				return net_udp_error;
			}
			forget_address(d);
			d->by_hand = true;
			d->ip = s->ip;
			d->netmask = s->netmask;
			d->gateway = s->gateway;
			d->broadcast = s->ip | ~s->netmask;
			d->dns_by_hand = s->dns;
			printf("NET: device %u's address was set to %u.%u.%u.%u\n", (unsigned)id + 1, (unsigned)(d->ip >> 24),
				(unsigned)(d->ip >> 16) & 0xFF, (unsigned)(d->ip >> 8) & 0xFF, (unsigned)d->ip & 0xFF);
			arp_probe(id, d->ip); // (so that everyone knows)
			return net_udp_ok;
		case net_set_dns:
			d->dns_by_hand = s->dns;
			return net_udp_ok;
	}
	return net_udp_error;
}

void device_set(cap_id from, const net_device_set *set, bool allowed){
	const u32 status = allowed ? change(set->which, set) : net_udp_not_allowed;
	ports_answer(from, NET_DEVICE_SET, set->uid, status, NULL, 0);
}
