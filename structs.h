//              ---- structs.h ----
// this source code (making up part of the NET engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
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
#define MAX_IP_HEADER 60 // (with its options)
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

#define IP_FO_WHOLE 0x4000 // it can't be split up on the way
#define IP_FO_MORE 0x2000 // there are more parts
#define IP_FO_OFFSET 0x1FFF

// ICMP - internet control message protocol
#define ICMP_ECHO_REPLY 0
#define ICMP_UNREACHABLE 3
#define ICMP_ECHO 8

// Why it's unreachable
#define ICMP_NO_NETWORK 0
#define ICMP_NO_HOST 1
#define ICMP_NO_PROTOCOL 2
#define ICMP_NO_PORT 3
#define ICMP_TOO_BIG 4 // (and it can't be split up)

typedef struct __attribute__((__packed__)) {
	u8 type;
	u8 code;
	u16 checksum;
} net_icmp;

// (ICMP_ECHO and ICMP_ECHO_REPLY)
typedef struct __attribute__((__packed__)) {
	u8 type;
	u8 code;
	u16 checksum;
	u16 ident; // the answer has the same ones
	u16 number;
	u8 data[]; // (and the same as this)
} net_echo;

// (ICMP_UNREACHABLE) the start of the packet comes after this: its header, and at least 8 bytes
#define ICMP_ERROR_DATA 8
typedef struct __attribute__((__packed__)) {
	u8 type;
	u8 code;
	u16 checksum;
	u16 unused;
	u16 mtu; // (ICMP_TOO_BIG) what would fit (0: they don't say)
} net_icmp_error;

// UDP - user datagram protocol
typedef struct __attribute__((__packed__)) {
	u16 sport;
	u16 dport;
	u16 length; // with this header
	u16 checksum;
} net_udp;

// TCP - transmission control protocol
typedef struct __attribute__((__packed__)) {
	u16 sport;
	u16 dport;
	u32 seq; // the number of its first byte
	u32 ack; // and of the next one that the sender hasn't had
	u8 header; // how many u32s this is, with its options (in the top 4 bits)
	u8 flags;
	u16 window; // how many more there's room for
	u16 checksum;
	u16 urgent;
} net_tcp;

// what its checksum (and TCP's) covers too
typedef struct __attribute__((__packed__)) {
	u32 sip;
	u32 dip;
	u8 zero;
	u8 proto;
	u16 length;
} pseudo_ip;

// DHCP - dynamic host configuration protocol
#define DHCP_PORT_SERVER 67
#define DHCP_PORT_CLIENT 68
#define DHCP_OP_REQ 1
#define DHCP_OP_REPLY 2
#define DHCP_BROADCAST 0x8000 // (reply to everyone, as we don't have an address)
#define DHCP_COOKIE 0x63825363

typedef struct __attribute__((__packed__)) {
	u8 op_code;
	u8 ht;
	u8 hal;
	u8 hops;
	u32 ident;
	u16 secs;
	u16 flags;
	u32 client_ip;
	u32 your_ip;
	u32 server_ip;
	u32 gateway_ip;
	u8 cha[16];
	u8 sname[64];
	u8 bootfile[128];
	u32 cookie;
	u8 options[]; // each is what it is, how long, and then that much data
} net_dhcp;

// What sort of message it is (in the option for that)
enum { DHCP_DISCOVER = 1, DHCP_OFFER, DHCP_REQUEST, DHCP_DECLINE, DHCP_ACK, DHCP_NAK, DHCP_RELEASE };

// The options that we use
enum {
	DHCP_OPT_PAD = 0, // (this and END are only one byte)
	DHCP_OPT_NETMASK = 1,
	DHCP_OPT_GATEWAY = 3,
	DHCP_OPT_DNS = 6,
	DHCP_OPT_BROADCAST = 28,
	DHCP_OPT_IP = 50,
	DHCP_OPT_LEASE = 51,
	DHCP_OPT_TYPE = 53,
	DHCP_OPT_SERVER = 54,
	DHCP_OPT_WANTED = 55,
	DHCP_OPT_RENEW = 58,
	DHCP_OPT_REBIND = 59,
	DHCP_OPT_END = 255
};

#endif
