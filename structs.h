//              ---- structs.h ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#ifndef structs_h
#define structs_h

#include "sys/types.h"

// Ethernet
#define ARP_PACKET 0x806
#define IP_PACKET 0x800

// a packet on ethernet always has this header
typedef struct __attribute__((__packed__)) {
	u8 dst[6];
	u8 src[6];
	u16 type;
} net_ether;

// ARP - address resolution protocol
#define ARP_OP_REQ 1
#define ARP_OP_REPLY 2

typedef struct __attribute__((__packed__)) {
	u16 hard_type;
	u16 prot_type;
	u8 hard_size;
	u8 prot_size;
	u16 op;
	u8 enet_sender[6];
	u32 ip_sender;
	u8 enet_target[6];
	u32 ip_target;
} net_arp_ip;

// IP - internet protocol (v4)
#define IP_VER 4
#define IP_TYPE_ICMP 1
#define IP_TYPE_TCP 6
#define IP_TYPE_UDP 17

typedef struct __attribute__((__packed__)) {
	u8 HL : 4; // how many u32s this header is
	u8 version : 4;
	u8 tos;
	u16 TL; // how long it is, with this header
	u16 ident;
	u16 FO; // flags, and which part of the message this is
	u8 TTL;
	u8 proto;
	u16 HC; // checksum of this header
	u32 src;
	u32 dst;
} net_ip;

#define IP_FO_MORE 0x2000 // there are more parts
#define IP_FO_OFFSET 0x1FFF

// UDP - user datagram protocol
typedef struct __attribute__((__packed__)) {
	u16 sport;
	u16 dport;
	u16 length; // with this header
	u16 checksum;
} net_udp;

#endif
