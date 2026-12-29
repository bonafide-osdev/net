//              ---- dhcp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement a DHCP client here

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"

#include "../net.h"

#define SECOND 100
#define FIRST_WAIT (4 * SECOND) // (each is twice the one before)
#define LONGEST_WAIT (64 * SECOND)
#define FOREVER 0xFFFFFFFF // (a lease that doesn't end)

static u64 now(void){
	u64 time = 0;
	get_time(&time);
	return time;
}

// Send a server a message, with these options. (All of them: IP_EVERYONE)
static bool send_message(size_t id, u32 server, const u8 *options, size_t length){
	struct device *d = device_get(id);
	const u32 ip = d->ip;
	net_dhcp *nd = calloc(1, sizeof(net_dhcp) + length);
	if(nd == NULL){
		return false;
	}
	if(d->link_local){
		d->ip = 0; // (a server doesn't want to know about that one)
	}
	nd->op_code = DHCP_OP_REQ;
	nd->ht = 1; // ethernet
	nd->hal = 6; // hardware addresses are 6 bytes
	nd->ident = htonl(d->dhcp.ident);
	nd->secs = htons((now() - d->dhcp.start) / SECOND);
	nd->client_ip = htonl(d->ip); // (we can only get an answer at it if we have it)
	nd->flags = htons((d->ip == 0) ? DHCP_BROADCAST : 0);
	memcpy(nd->cha, d->mac, sizeof(d->mac));
	nd->cookie = htonl(DHCP_COOKIE);
	memcpy(nd->options, options, length);
	bool ok = udp_send_mesg(id, nd, sizeof(net_dhcp) + length, server, DHCP_PORT_SERVER, DHCP_PORT_CLIENT);
	d->ip = ip;
	free(nd);
	return ok;
}

static bool send_discover(size_t id){
	static const u8 options[] = {
		DHCP_OPT_TYPE, 1, DHCP_DISCOVER,
		DHCP_OPT_WANTED, 4, DHCP_OPT_NETMASK, DHCP_OPT_GATEWAY, DHCP_OPT_DNS, DHCP_OPT_BROADCAST,
		DHCP_OPT_END,
	};
	return send_message(id, IP_EVERYONE, options, sizeof(options));
}

static u8 *put_number(u8 *option, u8 what, u32 number){
	*option++ = what;
	*option++ = 4;
	for(int shift = 24; shift >= 0; shift -= 8){
		*option++ = number >> shift;
	}
	return option;
}

// Ask for the address that we were offered, or to keep the one that we have
static bool send_request(size_t id){
	const struct device *d = device_get(id);
	u8 options[32] = { DHCP_OPT_TYPE, 1, DHCP_REQUEST }, *next = options + 3;
	if(d->dhcp.state == dhcp_sent_request){
		next = put_number(next, DHCP_OPT_IP, d->dhcp.ip);
		next = put_number(next, DHCP_OPT_SERVER, d->dhcp.server);
	}
	*next++ = DHCP_OPT_END;
	return send_message(id, (d->dhcp.state == dhcp_do_renew) ? d->dhcp.server : IP_EVERYONE, options, next - options);
}

// Start to ask something. It's said again until there's an answer
static bool ask(size_t id, dhcp_state state){
	struct dhcp_status *dhcp = &device_get(id)->dhcp;
	dhcp->state = state;
	dhcp->wait = FIRST_WAIT;
	dhcp->start = now();
	dhcp->retry = dhcp->start + dhcp->wait;
	return (state == dhcp_sent_discover) ? send_discover(id) : send_request(id);
}

bool dhcp_start(size_t id){
	struct device *d = device_get(id);
	memset(&d->dhcp, 0, sizeof(d->dhcp));
	if(!d->link_local){
		d->ip = d->netmask = d->gateway = d->broadcast = d->dns = 0;
	}
	d->dhcp.ident = (u32)now() ^ (d->mac[3] << 24 | d->mac[4] << 16 | d->mac[5] << 8 | id); // (different to everyone else's)
	printf("NET: looking for a DHCP server, for device %u\n", (unsigned)id + 1);
	return ask(id, dhcp_sent_discover);
}

void dhcp_check(void){
	const struct device *d;
	for(size_t id = 0; (d = device_get(id)) != NULL; id++){
		struct dhcp_status *dhcp = &device_get(id)->dhcp;
		const u64 time = now();
		if(d->ip != 0 && !d->link_local && time >= dhcp->lease){
			printf("NET: device %u can't use its address any more\n", (unsigned)id + 1);
			dhcp_start(id);
		}else if(dhcp->state == dhcp_do_ok && time >= dhcp->renew){
			ask(id, dhcp_do_renew);
		}else if(dhcp->state == dhcp_do_renew && time >= dhcp->rebind){
			ask(id, dhcp_do_rebind);
		}else if(dhcp->state != dhcp_none && dhcp->state != dhcp_do_ok && time >= dhcp->retry){
			if(dhcp->state == dhcp_sent_request && dhcp->wait >= LONGEST_WAIT){
				dhcp_start(id); // (that server's gone, so look for another)
				continue;
			}
			dhcp->wait = (dhcp->wait < LONGEST_WAIT) ? dhcp->wait * 2 : LONGEST_WAIT;
			dhcp->retry = time + dhcp->wait;
			if(dhcp->state == dhcp_sent_discover){
				send_discover(id);
			}else{
				send_request(id);
			}
		}
	}
}

// What a server said
struct answer {
	u8 type;
	u32 server;
	u32 netmask;
	u32 gateway;
	u32 dns;
	u32 broadcast;
	// These are in seconds. (0: it didn't say)
	u32 lease;
	u32 renew;
	u32 rebind;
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
			case DHCP_OPT_LEASE:
				a->lease = number;
				break;
			case DHCP_OPT_RENEW:
				a->renew = number;
				break;
			case DHCP_OPT_REBIND:
				a->rebind = number;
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
	printf("NET: offered " IP_FORMAT " by " IP_FORMAT "\n", IP_PARTS(ip), IP_PARTS(a->server));
	if(!ask(id, dhcp_sent_request)){
		printf("NET: couldn't ask for it\n");
	}
}

// Yay, we can have this address
static void got_ack(size_t id, u32 ip, const struct answer *a){
	struct device *d = device_get(id);
	const bool is_new = d->ip != ip;
	// (they're in seconds, and what's not in order isn't used)
	const u64 lease = (a->lease != 0) ? a->lease : FOREVER;
	const u64 rebind = (a->rebind != 0 && a->rebind < lease) ? a->rebind : lease * 7 / 8;
	const u64 renew = (a->renew != 0 && a->renew < rebind) ? a->renew : ((lease / 2 < rebind) ? lease / 2 : rebind);
	d->link_local = false;
	d->ip = d->dhcp.ip = ip;
	d->dhcp.server = a->server;
	d->netmask = a->netmask;
	d->gateway = a->gateway;
	d->dns = a->dns;
	d->broadcast = (a->broadcast != 0) ? a->broadcast : ip | ~a->netmask;
	d->dhcp.lease = (lease == FOREVER) ? ~(u64)0 : d->dhcp.start + lease * SECOND;
	d->dhcp.rebind = (lease == FOREVER) ? ~(u64)0 : d->dhcp.start + rebind * SECOND;
	d->dhcp.renew = (lease == FOREVER) ? ~(u64)0 : d->dhcp.start + renew * SECOND;
	d->dhcp.state = dhcp_do_ok;
	if(is_new){
		printf("NET: device %u's address is " IP_FORMAT "\n", (unsigned)id + 1, IP_PARTS(ip));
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
	}else if(d->dhcp.state == dhcp_sent_request || d->dhcp.state == dhcp_do_renew || d->dhcp.state == dhcp_do_rebind){
		if(a.type == DHCP_ACK && nd->your_ip != 0){
			got_ack(id, ntohl(nd->your_ip), &a);
		}else if(a.type == DHCP_NAK){
			printf("NET: device %u can't have " IP_FORMAT "\n", (unsigned)id + 1, IP_PARTS(d->dhcp.ip));
			dhcp_start(id);
		}
	}
}
