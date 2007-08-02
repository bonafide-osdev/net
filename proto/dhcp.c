//              ---- dhcp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement a DHCP client here

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"

#include "../net.h"

// Send the server(s) a message, with these options
static bool send_message(size_t id, const u8 *options, size_t length){
	const struct device *d = device_get(id);
	net_dhcp *nd = calloc(1, sizeof(net_dhcp) + length);
	if(nd == NULL){
		return false;
	}
	nd->op_code = DHCP_OP_REQ;
	nd->ht = 1; // ethernet
	nd->hal = 6; // hardware addresses are 6 bytes
	nd->ident = htonl(d->dhcp.ident);
	nd->flags = htons(DHCP_BROADCAST);
	memcpy(nd->cha, d->mac, sizeof(d->mac));
	nd->cookie = htonl(DHCP_COOKIE);
	memcpy(nd->options, options, length);
	bool ok = udp_send_mesg(id, nd, sizeof(net_dhcp) + length, IP_EVERYONE, DHCP_PORT_SERVER, DHCP_PORT_CLIENT);
	free(nd);
	return ok;
}

bool dhcp_start(size_t id){
	static const u8 options[] = {
		DHCP_OPT_TYPE, 1, DHCP_DISCOVER,
		DHCP_OPT_WANTED, 4, DHCP_OPT_NETMASK, DHCP_OPT_GATEWAY, DHCP_OPT_DNS, DHCP_OPT_BROADCAST,
		DHCP_OPT_END,
	};
	struct device *d = device_get(id);
	u64 now = 0;
	get_time(&now);
	memset(&d->dhcp, 0, sizeof(d->dhcp));
	d->dhcp.ident = (u32)now ^ (d->mac[3] << 24 | d->mac[4] << 16 | d->mac[5] << 8 | id); // (different to everyone else's)
	d->dhcp.state = dhcp_sent_discover;
	printf("NET: looking for a DHCP server, for device %u\n", (unsigned)id + 1);
	return send_message(id, options, sizeof(options));
}

static u8 *put_number(u8 *option, u8 what, u32 number){
	*option++ = what;
	*option++ = 4;
	for(int shift = 24; shift >= 0; shift -= 8){
		*option++ = number >> shift;
	}
	return option;
}

// Ask for the address that we were offered
static bool send_request(size_t id){
	const struct device *d = device_get(id);
	u8 options[32] = { DHCP_OPT_TYPE, 1, DHCP_REQUEST }, *next = options + 3;
	next = put_number(next, DHCP_OPT_IP, d->dhcp.ip);
	next = put_number(next, DHCP_OPT_SERVER, d->dhcp.server);
	*next++ = DHCP_OPT_END;
	return send_message(id, options, next - options);
}

// What a server said
struct answer {
	u8 type;
	u32 server;
	u32 netmask;
	u32 gateway;
	u32 dns;
	u32 broadcast;
};

static bool read_options(struct answer *a, const u8 *data, size_t length){
	size_t i = 0;
	while(i < length && data[i] != DHCP_OPT_END){
		if(data[i] == DHCP_OPT_PAD){
			i++;
			continue;
		}
		if(i + 2 > length || i + 2 + data[i + 1] > length){
			return false;
		}
		const u8 what = data[i], size = data[i + 1];
		const u8 *value = &data[i + 2];
		u32 number = 0; // (or the first of them)
		if(size >= 4){
			number = (u32)value[0] << 24 | value[1] << 16 | value[2] << 8 | value[3];
		}
		i += 2 + size;
		switch(what){
			case DHCP_OPT_TYPE:
				a->type = (size >= 1) ? value[0] : 0;
				break;
			case DHCP_OPT_SERVER:
				a->server = number;
				break;
			case DHCP_OPT_NETMASK:
				a->netmask = number;
				break;
			case DHCP_OPT_GATEWAY:
				a->gateway = number;
				break;
			case DHCP_OPT_DNS:
				a->dns = number;
				break;
			case DHCP_OPT_BROADCAST:
				a->broadcast = number;
				break;
			default: // (we didn't ask for it)
				break;
		}
	}
	return a->type != 0;
}

#define IP_FORMAT "%u.%u.%u.%u"
#define IP_PARTS(IP) (unsigned)((IP) >> 24), (unsigned)((IP) >> 16 & 0xFF), (unsigned)((IP) >> 8 & 0xFF), (unsigned)((IP) & 0xFF)

// We asked who has an address for us
static void got_offer(size_t id, u32 ip, const struct answer *a){
	struct device *d = device_get(id);
	d->dhcp.ip = ip;
	d->dhcp.server = a->server;
	d->dhcp.state = dhcp_sent_request;
	printf("NET: offered " IP_FORMAT " by " IP_FORMAT "\n", IP_PARTS(ip), IP_PARTS(a->server));
	if(!send_request(id)){
		printf("NET: couldn't ask for it\n");
	}
}

void new_dhcp_packet(size_t id, u32 sip, const void *data, size_t length){
	const net_dhcp *nd = data;
	const struct device *d = device_get(id);
	struct answer a = { .server = sip };
	if(length < sizeof(net_dhcp) || nd->op_code != DHCP_OP_REPLY || ntohl(nd->cookie) != DHCP_COOKIE
			|| ntohl(nd->ident) != d->dhcp.ident || memcmp(nd->cha, d->mac, sizeof(d->mac)) != 0){
		return; // (it's for someone else)
	}
	if(!read_options(&a, nd->options, length - sizeof(net_dhcp))){
		printf("NET: a DHCP message is damaged\n");
		return;
	}
	if(d->dhcp.state == dhcp_sent_discover && a.type == DHCP_OFFER){
		got_offer(id, ntohl(nd->your_ip), &a);
	}
}
