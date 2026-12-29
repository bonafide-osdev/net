//              ---- main.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we have serveral jobs, but basically
// we connect with network drivers
// connect with protocols
// connect with user-space applications

// this means we can:
//	send and recieve packets (with the correct protocol header (and tail))
//	share devices between users (with the auth engines help)
//	provide a complete protocol stack

#include <pthread.h>
#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/threads.h"
#include "extra/diag.h"
#include "auth/auth.h"
#include "devmgr/devmgr.h"

#include "net.h"
#include "proto/tcp.h"

// Any of the packets that devmgr, the drivers or programs send
union packet {
	net_packet header; // (devmgr's is the same)
	devmgr_find_class found;
	devmgr_driver_lost lost;
	net_ident ident;
	net_data data;
	net_udp_ask udp_ask;
	net_udp_data udp_data;
	net_tcp_message tcp;
	net_ping_ask ping;
	net_device_set set;
	u8 client[sizeof(auth_packet) + sizeof(auth_service_cap)]; // (from auth)
	u8 space[sizeof(net_udp_data) + NET_UDP_MAX]; // (the biggest)
};

// Users' programs, by their caps
struct client {
	struct client *next;
	cap_id program;
	u32 rights; // what they're allowed to do (AUTH_RIGHT_*)
};
static struct client *clients = NULL;

// auth says that a program can talk to us
static void client_add(const auth_service_cap *asc){
	if(asc->user == 0){
		return; // (it's part of the system)
	}
	struct client *c = malloc(sizeof(struct client));
	if(c == NULL){
		printf("NET: no memory for a program\n");
		cap_destroy(asc->cap); // (or we wouldn't know that it isn't a driver)
		return;
	}
	*c = (struct client){ clients, asc->cap, asc->rights };
	clients = c;
}

// NULL: it isn't a user's
static const struct client *client_find(cap_id program){
	const struct client *c = clients;
	while(c != NULL && c->program.id != program.id){
		c = c->next;
	}
	return c;
}

static bool is_setter(cap_id program){
	const struct client *c = client_find(program);
	return c != NULL && (c->rights & AUTH_RIGHT_NETWORK) != 0;
}

static void client_gone(cap_id program){
	for(struct client **c = &clients; *c != NULL; c = &(*c)->next){
		if((*c)->program.id == program.id){
			struct client *gone = *c;
			*c = gone->next;
			free(gone);
			return;
		}
	}
}

static void handle_message(cap_id from, const union packet *p, size_t size, cap_id cap){
	if((p->header.type == NET_IDENT_DEVICE || p->header.type == NET_PACKET_RECV) && client_find(from) != NULL){
		printf("NET: a program says it's a driver\n"); // (it would see what everyone sends)
		return;
	}
	if(from.id == devmgr_get_cap().id){
		if(size == sizeof(p->found) && p->header.type == DEVMGR_ENGINE_FIND_CLASS && cap.id != 0){
			// The driver knows, and will say what it has. There could be more
			printf("NET: found a driver, cap = 0x%x\n", (unsigned)cap.id);
			if(!devmgr_remember_driver(cap, p->found.driver)){
				printf("NET: no memory\n");
			}
			if(!devmgr_want_class("Networking")){
				printf("NET: couldn't talk to devmgr\n");
			}
			return;
		}
		if(size == sizeof(p->lost) && p->header.type == DEVMGR_DRIVER_LOST){
			device_driver_lost(p->lost.driver);
			return;
		}
	}else if(size == sizeof(p->ident) && p->header.type == NET_IDENT_DEVICE){
		if(!device_add(from, p->ident.drivid, p->ident.mac)){
			printf("NET: couldn't add a device\n");
		}
		return;
	}else if(size >= sizeof(p->data) && p->header.type == NET_PACKET_RECV && p->data.length <= size - sizeof(p->data)){
		device_recv_packet(from, &p->data);
		return;
	}else if(size == sizeof(p->udp_ask) && (p->header.type == NET_UDP_OPEN || p->header.type == NET_UDP_CLOSE
			|| p->header.type == NET_UDP_RECV || p->header.type == NET_UDP_PEEK)){
		ports_ask(from, &p->udp_ask);
		return;
	}else if(size == sizeof(p->udp_ask) && p->header.type == NET_DEVICE_INFO){
		device_ask(from, &p->udp_ask);
		return;
	}else if(size == sizeof(p->set) && p->header.type == NET_DEVICE_SET){
		device_set(from, &p->set, is_setter(from));
		return;
	}else if(size >= sizeof(p->udp_data) && p->header.type == NET_UDP_SEND && p->udp_data.length == size - sizeof(p->udp_data)){
		ports_send(from, &p->udp_data);
		return;
	}else if(size == sizeof(p->ping) && p->header.type == NET_PING){
		pings_ask(from, &p->ping);
		return;
	}else if(size >= sizeof(p->tcp) && p->header.type == NET_TCP && p->header.data_length == size - sizeof(net_packet)){
		sockets_message(from, &p->tcp);
		return;
	}else if(from.id == auth_get_cap().id && p->header.type == AUTH_SERVICE_CAP && size == sizeof(p->client)){
		auth_service_cap asc;
		memcpy(&asc, &p->client[sizeof(auth_packet)], sizeof(asc));
		client_add(&asc);
		return;
	}
	printf("NET: not sure how to handle 0x%x (%u bytes)\n", (unsigned)p->header.type, (unsigned)size);
}

static pthread_mutex_t net_lock; // (for everything but the messages)

#define THREAD_STACK 0x4000

// DHCP has things to do at certain times, and programs only wait for so long
static void timer(void *param){
	(void)param;
	for(u32 tenths = 0; thread_sleep(100); tenths++){
		pthread_mutex_lock(&net_lock);
		ports_check();
		pings_check();
		tcp_check();
		sockets_check();
		if(tenths % 10 == 0){
			dhcp_check();
			link_local_check();
			arp_check();
			ip_parts_check();
		}
		pthread_mutex_unlock(&net_lock);
	}
	printf("NET: can't wait, so addresses won't be renewed\n");
}

int main(void){
	set_description("NET");
	if(!auth_init_connect() || !devmgr_init(auth_get_service("devmgr"))){
		printf("NET: could not start, there's no devmgr\n");
		return 1;
	}
	if(!devmgr_want_class("Networking")){
		printf("NET: couldn't ask for drivers\n");
	}
	if(pthread_mutex_init(&net_lock, NULL) != 0 || create_thread(timer, NULL, THREAD_STACK).id == 0){
		printf("NET: could not start, there's no memory\n");
		return 1;
	}
	printf("This is NET, I will be your network connector today\n");
	while(1){
		static union packet p;
		// (some can come while we wait for something else from auth)
		for(auth_service_cap kept; auth_kept_client(&kept); ){
			client_add(&kept);
		}
		cap_id from = { CAP_ALL }, cap = { 0 };
		size_t size = ipc_recv(&from, &p, sizeof(p), &cap, 1, true);
		if(size >= sizeof(p.header)){
			pthread_mutex_lock(&net_lock);
			handle_message(from, &p, size, cap);
			sockets_check();
			pthread_mutex_unlock(&net_lock);
		}else if(size == 0){
			if(from.id != CAP_ALL){
				pthread_mutex_lock(&net_lock);
				device_driver_gone(from);
				client_gone(from);
				ports_program_gone(from);
				pings_program_gone(from);
				sockets_program_gone(from);
				sockets_check();
				cap_destroy(from); // (its cap is ours to free)
				pthread_mutex_unlock(&net_lock);
			}
			yield(); // (NPM's doesn't wait)
		}
	}
}
