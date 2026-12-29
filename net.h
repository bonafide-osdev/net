//              ---- net.h ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#ifndef net_h
#define net_h

#include "sys/types.h"
#include "sys/cap.h"
#include "net/net.h"
#include "net/udp.h"
#include "net/ping.h"
#include "net/tcp.h"

#include "structs.h"

// What goes over a network has the biggest byte first
static inline u16 ntohs(u16 n){
	return __builtin_bswap16(n);
}
static inline u16 htons(u16 n){
	return __builtin_bswap16(n);
}
static inline u32 ntohl(u32 n){
	return __builtin_bswap32(n);
}
static inline u32 htonl(u32 n){
	return __builtin_bswap32(n);
}

// devices.c: network cards. (Everywhere here, an id is a place in a list, from 0.
// Their drivers are told one more than that)
typedef enum {
	dhcp_none,
	dhcp_sent_discover,
	dhcp_sent_request,
	dhcp_do_ok, // we have an address
	dhcp_do_renew, // and are asking its server if we can keep it
	dhcp_do_rebind // and are asking all of them, as it hasn't answered
} dhcp_state;

struct dhcp_status {
	dhcp_state state;
	u32 ident; // what this conversation's called
	u32 ip; // which ip have we been offered ?
	u32 server; // who by
	// Times (in 100ths of a second)
	u64 start; // when we asked for it: what the server says is from then
	u64 renew; // when to ask its server again
	u64 rebind; // when to ask any server
	u64 lease; // when it isn't ours any more
	u64 retry; // when to say it again, if nobody answers
	u32 wait; // how long that was
};

struct device {
	cap_id cap; // to talk to its driver (CAP_ALL: that has ended, and could be back)
	u32 driver_id; // devmgr's id for that
	bool lost; // it won't be back
	u32 drivid; // the driver's id for it
	u8 mac[6];
	// (these are all 0 until it has an address)
	u32 ip;
	u32 netmask;
	u32 gateway;
	u32 broadcast;
	u32 dns;
	u32 dns_by_hand; // someone said to use this one instead (0: they didn't)
	bool by_hand; // did someone say what the address is ?
	struct dhcp_status dhcp;
	bool link_local; // is it one that we chose, as there's no DHCP server ?
	struct { // (that one, or what it might be)
		u32 ip;
		u32 probes; // how many times have we asked if someone has it ?
		u32 tries; // how many did someone have ?
	} local;
};

bool device_add(cap_id driver, u32 drivid, const u8 mac[6]);
void device_driver_gone(cap_id driver);
void device_driver_lost(u32 driver_id);
struct device *device_get(size_t id);
// A packet has come in
void device_recv_packet(cap_id from, const net_data *nd);
// Send one
bool device_send_packet(size_t id, const void *data, size_t length);

// protocols.c: what the packets are for
void protocol_new_packet(size_t id, void *data, size_t length);
bool protocol_send_packet(size_t id, const void *data, size_t length, const u8 mac[6], u16 proto);

// (These are in proto/. What they get doesn't have the headers from before theirs, and
// IP addresses are numbers: not as they are in packets)
void new_arp_packet(size_t id, const void *data, size_t length);
void new_ip_packet(size_t id, void *data, size_t length);
void new_icmp_packet(size_t id, u32 sip, u32 dip, u32 ttl, void *data, size_t length);
bool new_udp_packet(size_t id, u32 sip, u32 dip, void *data, size_t length); // (false: nobody has that port)
void new_dhcp_packet(size_t id, u32 sip, const void *data, size_t length);

// Send something. (false: it couldn't be sent)
bool send_ip_packet(size_t id, const void *data, size_t length, u32 dip, u8 proto);
// (from one of our addresses. If it's to one of them too, ip_check deals with it)
bool send_ip_from(size_t id, u32 sip, const void *data, size_t length, u32 dip, u8 proto);
void ip_deliver(size_t id, const net_ip *packet, void *inside, size_t length); // one's here, and it's for us
// parts.c: some of a packet that was too big. It's delivered once it's all here
void new_ip_part(size_t id, const net_ip *packet, const void *inside, size_t length);
void ip_parts_check(void); // (something calls this each second)
// icmp.c: tell whoever sent this that they can't
void icmp_send_unreachable(size_t id, const net_ip *packet, const void *inside, size_t length, u8 code);
// Something that we sent couldn't get there. (mtu's for ICMP_TOO_BIG)
void ip_not_delivered(const net_ip *packet, size_t length, u8 code, u32 mtu);
void ip_check(void); // deal with what we've sent to ourselves
bool is_ours(u32 ip); // is it this computer's address ?
// Which device to use to get there, and what our address is (it can be NULL). false: there isn't one
bool find_way(u32 ip, size_t *id, u32 *ours);
bool udp_send_mesg(size_t id, const void *data, size_t length, u32 dip, u16 dport, u16 sport);

// Send an IP packet to whoever has this address (or to the gateway). If we don't know who that
// is, it's kept until they say
bool arp_send(size_t id, u32 ip, const void *packet, size_t length);
void arp_check(void); // (something calls this each second)
// Ask who has an address, that we might use or do
bool arp_probe(size_t id, u32 ip);

// Tell a program about one of the devices
void device_ask(cap_id from, const net_udp_ask *ask);
// Say what one's address is, for a program that's allowed to
void device_set(cap_id from, const net_device_set *set, bool allowed);

// ports.c: the UDP ports that programs have
void ports_ask(cap_id from, const net_udp_ask *ask); // open one, close it, or wait for a packet
void ports_send(cap_id from, const net_udp_data *nud);
// Answer a program that asked us something, with this data (if there is any)
void ports_answer(cap_id to, u32 type, u32 uid, u32 status, const void *data, size_t length);
bool ports_new_packet(u32 sip, u16 sport, u16 dport, const void *data, size_t length); // (false: nobody has it)
void ports_refused(u16 number, u32 their_ip, u16 their_port); // nobody has the port that one sent to
void ports_check(void); // has anyone waited for long enough ?
void ports_program_gone(cap_id program);

// pings.c: programs' pings
void pings_ask(cap_id from, const net_ping_ask *ask);
void ping_answered(u32 sip, u32 ttl, const net_echo *echo, size_t length);
void ping_not_delivered(u32 ip, const net_echo *echo); // one of ours can't get to this address
void pings_check(void);
void pings_program_gone(cap_id program);

// sockets.c: programs' TCP connections. (Each has a cap of its own)
void sockets_message(cap_id from, const net_tcp_message *m);
void sockets_check(void);
void sockets_program_gone(cap_id cap);

// Get an address for a device
bool dhcp_start(size_t id);
// Do what it's time for, for all of them. (Something calls this each second)
void dhcp_check(void);

// Give devices an address if there's no DHCP server. (The same)
void link_local_check(void);
void link_local_taken(size_t id, u32 ip); // another computer has this address

#define IP_EVERYONE 0xFFFFFFFF // (on the local network)

// The checksum that IP and what goes in it have. (Of something that has its own in it,
// it's 0)
u16 onescomp(const void *data, size_t length);

#endif
