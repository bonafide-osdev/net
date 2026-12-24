//              ---- ports.c ----
// this source code (making up part of the NET engine)
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// The UDP ports that programs have. What comes to one is kept until its program asks
//
// TODO: should only some users have ports below 1024 ?

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"

#include "../net.h"

#define MAX_KEPT 0x8000 // how much is kept for a port, in bytes (then new ones are lost)
#define FIRST_FREE 49152 // (the ports from here are for whoever wants one)

struct packet {
	struct packet *next;
	u32 ip;
	u16 port;
	size_t length;
	u8 data[];
};

struct port {
	struct port *next;
	u16 number;
	cap_id owner;
	struct packet *packets; // (the oldest is first)
	size_t kept;
	bool waiting; // is the owner waiting for a packet ?
	u32 uid; // what it calls that
	u64 until; // and when to stop
	bool refused; // did it send something to a port that nobody has ?
	struct packet refused_by; // (which was this one)
};

static struct port *ports = NULL;

static struct port *find(u16 number){
	struct port *p = ports;
	while(p != NULL && p->number != number){
		p = p->next;
	}
	return p;
}

// (packet is NULL if there isn't one)
static void answer(cap_id to, u32 type, u32 uid, u32 status, u16 port, const struct packet *packet){
	static union {
		net_udp_data nud;
		u8 space[sizeof(net_udp_data) + NET_UDP_MAX];
	} r;
	const size_t length = (packet != NULL) ? packet->length : 0;
	r.nud = (net_udp_data){
		.header = { type, sizeof(net_udp_data) - sizeof(net_packet) + length },
		.uid = uid,
		.status = status,
		.port = port,
		.length = length,
	};
	if(packet != NULL){
		r.nud.their_ip = packet->ip;
		r.nud.their_port = packet->port;
		memcpy(r.nud.data, packet->data, length);
	}
	if(!ipc_reply(to, &r, sizeof(net_udp_data) + length, NULL, 0)){
		printf("NET: couldn't answer a program\n");
	}
}

void ports_answer(cap_id to, u32 type, u32 uid, u32 status, const void *data, size_t length){
	static struct {
		struct packet packet;
		u8 space[NET_UDP_MAX];
	} p;
	p.packet = (struct packet){ .length = length };
	if(length > 0){
		memcpy(p.packet.data, data, length);
	}
	answer(to, type, uid, status, 0, &p.packet);
}

// Give the owner the oldest packet, if it's waiting for one
static void give(struct port *p){
	struct packet *packet = p->packets;
	if(p->waiting && packet != NULL){
		p->waiting = false;
		p->packets = packet->next;
		p->kept -= sizeof(*packet) + packet->length;
		answer(p->owner, NET_UDP_RECV, p->uid, net_udp_ok, p->number, packet);
		free(packet);
	}
}

// The same, for something that was refused
static void give_refused(struct port *p){
	if(p->waiting && p->refused){
		p->waiting = false;
		p->refused = false;
		answer(p->owner, NET_UDP_RECV, p->uid, net_udp_refused, p->number, &p->refused_by);
	}
}

void ports_refused(u16 number, u32 their_ip, u16 their_port){
	struct port *p = find(number);
	if(p != NULL){
		p->refused = true;
		p->refused_by.ip = their_ip;
		p->refused_by.port = their_port;
		give_refused(p);
	}
}

// Say what the owner would get, but keep it
static void peek(const struct port *p, u32 uid){
	const struct packet *first = (p->packets != NULL) ? p->packets : p->refused ? &p->refused_by : NULL;
	const u32 status = (p->packets != NULL) ? net_udp_ok : p->refused ? net_udp_refused : net_udp_nothing;
	struct packet from = { 0 };
	if(first != NULL){
		from.ip = first->ip;
		from.port = first->port;
	}
	answer(p->owner, NET_UDP_PEEK, uid, status, p->number, &from);
}

static u16 free_port(void){
	static u16 last = 0;
	for(u32 i = 0; i <= 0xFFFF - FIRST_FREE; i++){
		const u16 number = FIRST_FREE + last;
		last = (last + 1) % (0x10000 - FIRST_FREE);
		if(find(number) == NULL){
			return number;
		}
	}
	return 0;
}

static void open_port(cap_id from, const net_udp_ask *ask){
	const u16 number = (ask->port == 0) ? free_port() : ask->port;
	u32 status = net_udp_ok;
	if(number == 0 || ask->port > 0xFFFF){
		status = net_udp_error;
	}else if(number == DHCP_PORT_CLIENT || find(number) != NULL){
		status = net_udp_in_use;
	}else{
		struct port *p = calloc(1, sizeof(struct port));
		if(p == NULL){
			status = net_udp_error;
		}else{
			p->number = number;
			p->owner = from;
			p->next = ports;
			ports = p;
		}
	}
	answer(from, NET_UDP_OPEN, ask->uid, status, number, NULL);
}

static void close_port(struct port *port){
	struct port **p = &ports;
	while(*p != port){
		p = &(*p)->next;
	}
	*p = port->next;
	while(port->packets != NULL){
		struct packet *next = port->packets->next;
		free(port->packets);
		port->packets = next;
	}
	free(port);
}

void ports_ask(cap_id from, const net_udp_ask *ask){
	if(ask->header.type == NET_UDP_OPEN){
		open_port(from, ask);
		return;
	}
	struct port *p = (ask->port <= 0xFFFF) ? find(ask->port) : NULL;
	const bool theirs = (p != NULL && p->owner.id == from.id);
	if(ask->header.type == NET_UDP_CLOSE){
		if(theirs){
			close_port(p);
		}
	}else if(theirs && ask->header.type == NET_UDP_PEEK){
		peek(p, ask->uid);
	}else if(!theirs || p->waiting){
		answer(from, ask->header.type, ask->uid, theirs ? net_udp_error : net_udp_not_yours, ask->port, NULL);
	}else{
		get_time(&p->until);
		p->until += ask->wait;
		p->uid = ask->uid;
		p->waiting = true;
		give(p);
		give_refused(p);
		if(p->waiting && ask->wait == 0){
			ports_check();
		}
	}
}

// Send it on all of the networks that there are. false: there aren't any
static bool send_everyone(const net_udp_data *nud){
	const struct device *d;
	bool sent = false;
	for(size_t i = 0; (d = device_get(i)) != NULL; i++){
		sent = (d->ip != 0 && udp_send_mesg(i, nud->data, nud->length, IP_EVERYONE, nud->their_port, nud->port)) || sent;
	}
	return sent;
}

void ports_send(cap_id from, const net_udp_data *nud){
	const struct port *p = (nud->port <= 0xFFFF) ? find(nud->port) : NULL;
	u32 status = net_udp_ok;
	size_t id;
	if(p == NULL || p->owner.id != from.id){
		status = net_udp_not_yours;
	}else if(nud->length > NET_UDP_MAX || nud->their_port == 0 || nud->their_port > 0xFFFF){
		status = net_udp_error;
	}else if(is_ours(nud->their_ip)){
		if(!ports_new_packet(nud->their_ip, nud->port, nud->their_port, nud->data, nud->length)){
			ports_refused(nud->port, nud->their_ip, nud->their_port);
		}
	}else if(nud->their_ip == IP_EVERYONE){
		status = send_everyone(nud) ? net_udp_ok : net_udp_no_way;
	}else if(!find_way(nud->their_ip, &id, NULL)){
		status = net_udp_no_way;
	}else if(!udp_send_mesg(id, nud->data, nud->length, nud->their_ip, nud->their_port, nud->port)){
		status = net_udp_error;
	}
	answer(from, NET_UDP_SEND, nud->uid, status, nud->port, NULL);
}

bool ports_new_packet(u32 sip, u16 sport, u16 dport, const void *data, size_t length){
	struct port *p = find(dport);
	if(p == NULL){
		return false;
	}
	const size_t size = sizeof(struct packet) + length;
	if(length > NET_UDP_MAX || size > MAX_KEPT - p->kept){
		return true; // (it's lost, which UDP allows)
	}
	struct packet *packet = malloc(size);
	if(packet == NULL){
		return true;
	}
	*packet = (struct packet){ .ip = sip, .port = sport, .length = length };
	memcpy(packet->data, data, length);
	struct packet **last = &p->packets;
	while(*last != NULL){
		last = &(*last)->next;
	}
	*last = packet;
	p->kept += size;
	give(p);
	return true;
}

void ports_check(void){
	u64 now;
	get_time(&now);
	for(struct port *p = ports; p != NULL; p = p->next){
		if(p->waiting && now >= p->until){
			p->waiting = false;
			answer(p->owner, NET_UDP_RECV, p->uid, net_udp_nothing, p->number, NULL);
		}
	}
}

void ports_program_gone(cap_id program){
	for(struct port *p = ports, *next; p != NULL; p = next){
		next = p->next;
		if(p->owner.id == program.id){
			close_port(p);
		}
	}
}
