//              ---- sockets.c ----
// this source code (making up part of the NET engine)
// is copyright 2008 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// Programs' TCP connections (see net/tcp.h). Each has a cap of its own, and is closed when
// the other end of that has gone
//
// TODO: should only some users have ports below 1024 ?

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"

#include "../net.h"
#include "tcp.h"

#define MAX_WAITING 64 // for one listener

struct socket {
	struct socket *next;
	cap_id cap;
	struct tcp *tcp;
	bool listens;
	bool again; // could what it's waiting for be done now ?
	struct wait {
		bool waiting; // has it asked for something that can't be done yet ?
		u64 until; // when to stop
		net_tcp_message asked; // (what that was)
		u8 *data; // and what to send
	} waits[3]; // (see which_wait)
};
#define WAITS 3

static struct socket *sockets = NULL;

// They can read, write, and ask about it at the same time
static struct wait *which_wait(struct socket *s, u32 what){
	switch(what){
		case net_tcp_accept:
		case net_tcp_recv: return &s->waits[0];
		case net_tcp_info: return &s->waits[1];
	}
	return &s->waits[2];
}

// (net's lock is held by whoever calls any of this)
static union {
	net_tcp_message m;
	u8 space[sizeof(net_tcp_message) + NET_TCP_MAX];
} r;

static struct socket *find(cap_id cap){
	struct socket *s = sockets;
	while(s != NULL && s->cap.id != cap.id){
		s = s->next;
	}
	return s;
}

static struct socket *add(cap_id cap){
	struct socket *s = calloc(1, sizeof(struct socket));
	if(s != NULL){
		s->cap = cap;
		s->next = sockets;
		sockets = s;
	}
	return s;
}

static void discard(struct socket *socket){
	struct socket **s = &sockets;
	while(*s != socket){
		s = &(*s)->next;
	}
	*s = socket->next;
	if(socket->tcp != NULL){
		tcp_close(socket->tcp);
	}
	for(size_t i = 0; i < WAITS; i++){
		free(socket->waits[i].data);
	}
	free(socket);
}

// Answer what was asked, with what's in r's data (if there's any), and maybe a cap
static bool answer(cap_id to, const net_tcp_message *asked, u32 status, size_t length, bool has_data, cap_id *cap){
	const size_t size = has_data ? length : 0;
	const struct socket *s = find(to);
	r.m = (net_tcp_message){
		.header = { NET_TCP, sizeof(net_tcp_message) - sizeof(net_packet) + size },
		.uid = asked->uid,
		.what = asked->what,
		.status = status,
		.length = length,
		.ready = asked->ready,
	};
	if(s != NULL && s->tcp != NULL){
		u16 port;
		tcp_addresses(s->tcp, &r.m.our_ip, &r.m.ip, &port);
		r.m.port = port;
		r.m.our_port = tcp_our_port(s->tcp);
	}
	if(!ipc_reply(to, &r, sizeof(net_tcp_message) + size, cap, (cap != NULL) ? 1 : 0)){
		printf("NET: couldn't answer a program\n");
		return false;
	}
	return true;
}

static u32 why(const struct tcp *t){
	switch(tcp_get_status(t)){
		case tcp_opening: return net_tcp_nothing;
		case tcp_open: return net_tcp_ok;
		case tcp_refused: return net_tcp_refused;
		case tcp_unreachable: return net_tcp_unreachable;
		case tcp_reset: return net_tcp_reset;
		case tcp_lost: return net_tcp_lost;
	}
	return net_tcp_error;
}

static u32 what_is_ready(const struct socket *s){
	if(s->tcp == NULL){
		return 0;
	}
	if(s->listens){
		return NET_TCP_LISTENS | (tcp_waiting(s->tcp) ? NET_TCP_CAN_READ : 0);
	}
	const tcp_status status = tcp_get_status(s->tcp);
	if(status == tcp_opening){
		return 0;
	}
	if(status != tcp_open){
		return NET_TCP_OVER | NET_TCP_CAN_READ | NET_TCP_CAN_WRITE; // (they won't wait)
	}
	return ((tcp_can_read(s->tcp) > 0 || tcp_read_all(s->tcp)) ? NET_TCP_CAN_READ : 0)
		| (tcp_can_write(s->tcp) > 0 ? NET_TCP_CAN_WRITE : 0);
}

// Give the program a new cap, for someone who's connected
static u32 accept(struct socket *s, const net_tcp_message *m){
	cap_id caps[2];
	// (both ends are ours at first. If the program made one, we could have to wait: it can be on another
	// machine, which nothing can talk to while we do)
	if(!create_cap((cap_id){ 0 }, caps)){
		return net_tcp_error;
	}
	struct socket *new = add(caps[0]);
	if(new == NULL){
		cap_destroy(caps[0]);
		cap_destroy(caps[1]);
		return net_tcp_error;
	}
	new->tcp = tcp_accept(s->tcp, new);
	u16 port;
	r.m = (net_tcp_message){
		.header = { NET_TCP, sizeof(net_tcp_message) - sizeof(net_packet) },
		.uid = m->uid,
		.what = m->what,
		.status = net_tcp_ok,
	};
	tcp_addresses(new->tcp, &r.m.our_ip, &r.m.ip, &port);
	r.m.port = port;
	r.m.our_port = tcp_our_port(new->tcp);
	if(!ipc_reply(s->cap, &r, sizeof(net_tcp_message), &caps[1], 1)){
		printf("NET: couldn't answer a program\n");
		cap_destroy(caps[1]);
	}
	return 0; // (that's the answer)
}

// Do what a program asked. false: it can't be done yet
static bool try(struct socket *s, const net_tcp_message *m, const u8 *data){
	u32 status = net_tcp_error;
	size_t length = 0;
	bool has_data = false;
	const bool usable = (s->tcp != NULL && !s->listens);
	switch(m->what){
		case net_tcp_connect:
			status = why(s->tcp);
			if(status == net_tcp_nothing) return false;
			break;
		case net_tcp_accept:
			if(!s->listens) break;
			if(!tcp_waiting(s->tcp)) return false;
			status = accept(s, m);
			if(status == 0) return true;
			break;
		case net_tcp_send:
			if(!usable) break;
			status = why(s->tcp);
			if(status != net_tcp_ok) break;
			length = tcp_write(s->tcp, data, m->length);
			if(length == 0 && m->length > 0){
				if(tcp_may_write(s->tcp)) return false; // (there's no room)
				status = net_tcp_end;
			}
			break;
		case net_tcp_recv:
			if(!usable) break;
			length = tcp_read(s->tcp, r.m.data, (m->length < NET_TCP_MAX) ? m->length : NET_TCP_MAX);
			has_data = true;
			if(length > 0 || m->length == 0){
				status = net_tcp_ok;
			}else if(why(s->tcp) != net_tcp_ok){
				status = why(s->tcp);
			}else if(tcp_read_all(s->tcp)){
				status = net_tcp_end;
			}else{
				return false;
			}
			break;
		case net_tcp_finish:
			if(!usable) break;
			tcp_finish(s->tcp);
			status = net_tcp_ok;
			break;
		case net_tcp_info: {
			const u32 ready = what_is_ready(s);
			if(m->ready != 0 && (ready & (m->ready | NET_TCP_OVER)) == 0) return false;
			net_tcp_message now = *m;
			now.ready = ready;
			answer(s->cap, &now, (s->tcp != NULL) ? why(s->tcp) : net_tcp_error, 0, false, NULL);
			return true;
		}
	}
	answer(s->cap, m, status, length, has_data, NULL);
	return true;
}

static void stop_waiting(struct wait *w){
	w->waiting = false;
	free(w->data);
	w->data = NULL;
}

static void ask(struct socket *s, const net_tcp_message *m){
	if(try(s, m, m->data)){
		return;
	}
	if(m->wait == 0){
		answer(s->cap, m, net_tcp_nothing, 0, false, NULL);
		return;
	}
	struct wait *w = which_wait(s, m->what);
	if(m->what == net_tcp_send){
		w->data = malloc(m->length);
		if(w->data == NULL){
			answer(s->cap, m, net_tcp_error, 0, false, NULL);
			return;
		}
		memcpy(w->data, m->data, m->length);
	}
	w->asked = *m;
	w->waiting = true;
	get_time(&w->until);
	w->until += m->wait;
}

// Start using a socket. Returns what went wrong, or net_tcp_ok
static u32 start(cap_id from, const net_tcp_message *m, struct socket **socket){
	size_t device;
	if(m->port > 0xFFFF){
		return net_tcp_error;
	}
	if(m->what == net_tcp_connect && !find_way(m->ip, &device, NULL)){
		return net_tcp_no_way;
	}
	struct socket *s = *socket = add(from);
	if(s == NULL){
		return net_tcp_error;
	}
	bool in_use = false;
	s->listens = (m->what == net_tcp_listen);
	s->tcp = s->listens ? tcp_listen(m->port, (m->length == 0 || m->length > MAX_WAITING) ? MAX_WAITING : m->length, s, &in_use)
	                    : tcp_connect(m->ip, m->port, s);
	if(s->tcp == NULL){
		discard(s);
		return in_use ? net_tcp_in_use : net_tcp_error;
	}
	return net_tcp_ok;
}

void sockets_message(cap_id from, const net_tcp_message *m){
	struct socket *s = find(from);
	const bool has_data = (m->what == net_tcp_send);
	if(m->header.data_length != sizeof(net_tcp_message) - sizeof(net_packet) + (has_data ? m->length : 0) || m->length > NET_TCP_MAX){
		answer(from, m, net_tcp_error, 0, false, NULL);
		return;
	}
	if(s == NULL && (m->what == net_tcp_connect || m->what == net_tcp_listen)){
		const u32 status = start(from, m, &s);
		if(status != net_tcp_ok || m->what == net_tcp_listen){
			answer(from, m, status, 0, false, NULL);
			return;
		}
	}else if(s == NULL || which_wait(s, m->what)->waiting || m->what == net_tcp_listen || (m->what == net_tcp_connect && s->listens)){
		answer(from, m, net_tcp_error, 0, false, NULL);
		return;
	}
	ask(s, m);
}

void tcp_news(void *owner){
	((struct socket *)owner)->again = true; // (tcp.c's still using it, so it's done in a moment)
}

// Returns whether anything was done
static bool check_socket(struct socket *s, u64 now){
	const bool again = s->again;
	bool did = false;
	s->again = false;
	for(size_t i = 0; i < WAITS; i++){
		struct wait *w = &s->waits[i];
		if(!w->waiting || !(again || now >= w->until)){
			continue;
		}
		const net_tcp_message asked = w->asked;
		if(try(s, &asked, w->data)){
			stop_waiting(w);
			did = true;
		}else if(now >= w->until){
			answer(s->cap, &asked, net_tcp_nothing, 0, false, NULL);
			stop_waiting(w);
		}
	}
	return did;
}

void sockets_check(void){
	u64 now;
	bool did;
	get_time(&now);
	do{ // (what's done for one can be news for another, if they're both ours)
		did = false;
		ip_check();
		for(struct socket *s = sockets; s != NULL; s = s->next){
			did |= check_socket(s, now);
		}
	}while(did);
}

void sockets_program_gone(cap_id cap){
	struct socket *s = find(cap);
	if(s != NULL){
		discard(s);
	}
}
