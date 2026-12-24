//              ---- devices.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"

#include "net.h"

static struct device **devices;
static size_t device_count = 0;

struct device *device_get(size_t id){
	return (id < device_count) ? devices[id] : NULL;
}

bool device_add(cap_id driver, u32 drivid, const u8 mac[6]){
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
	d->drivid = drivid;
	memcpy(d->mac, mac, sizeof(d->mac));
	devices[device_count++] = d;
	printf("NET: added device %u with mac %02x:%02x:%02x:%02x:%02x:%02x\n", (unsigned)device_count, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	net_ident ni = {
		.header = { NET_IDENT_DEVICE, sizeof(ni) - sizeof(net_packet) },
		.netid = device_count,
		.drivid = drivid,
	};
	memcpy(ni.mac, mac, sizeof(ni.mac));
	return ipc_reply(driver, &ni, sizeof(ni), NULL, 0) && dhcp_start(device_count - 1);
}

bool device_send_packet(size_t id, const void *data, size_t length){
	const struct device *d = device_get(id);
	if(d == NULL || length > NET_MAX_PACKET){
		return false;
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
			.dns = d->dns,
			.link_local = d->link_local,
		};
		memcpy(info.mac, d->mac, sizeof(info.mac));
	}
	ports_answer(from, NET_DEVICE_INFO, ask->uid, (d != NULL) ? net_udp_ok : net_udp_nothing, &info, sizeof(info));
}
