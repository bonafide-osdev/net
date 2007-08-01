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

#endif
