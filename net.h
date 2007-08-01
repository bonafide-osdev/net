//              ---- net.h ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#ifndef net_h
#define net_h

#include "sys/types.h"
#include "sys/cap.h"
#include "net/net.h"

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
struct device {
	cap_id cap; // to talk to its driver
	u32 drivid; // the driver's id for it
	u8 mac[6];
};

bool device_add(cap_id driver, u32 drivid, const u8 mac[6]);
struct device *device_get(size_t id);
// A packet has come in
void device_recv_packet(cap_id from, const net_data *nd);
// Send one
bool device_send_packet(size_t id, const void *data, size_t length);

// protocols.c: what the packets are for
void protocol_new_packet(size_t id, void *data, size_t length);

// (These are in proto/. What they get doesn't have the headers from before theirs, and
// IP addresses are numbers: not as they are in packets)
void new_arp_packet(size_t id, const void *data, size_t length);
void new_ip_packet(size_t id, void *data, size_t length);
void new_udp_packet(size_t id, u32 sip, u32 dip, void *data, size_t length);

// The checksum that IP and what goes in it have. (Of something that has its own in it,
// it's 0)
u16 onescomp(const void *data, size_t length);

#endif
