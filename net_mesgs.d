//              ---- net_mesgs.d ----
// this source code (making up part of the net engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// What net is sent, and sends: the same as libc's net/net.h
module net_mesgs;

extern (C) struct net_packet
{
	uint type;
	uint data_length; // (without this header)
}
