//              ---- main.d ----
// this source code (making up part of the net engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we have serveral jobs, but basically
// we connect with network drivers
// connect with protocols
// connect with user-space applications

// this means we can:
//	send and recieve packets (with the correct protocol header (and tail))
//	share devices between users (with the auth engines help)
//	provide a complete protocol stack

module main;

import core.stdc.stdio : printf;
import core.sys.bfos.os : set_description;
import net_mesgs;
import os.ipc;

int main()
{
	set_description("NET");
	printf("This is NET, I will be your network connector today\n");
	auto listener = new IPCListener;
	align(8) ubyte[4096] data;
	while (true)
	{
		cap_id from;
		cap_id[10] caps;
		size_t s = listener.recv(from, data, caps);
		if (s >= net_packet.sizeof) // (it doesn't wait yet)
			printf("NET: Packet is about 0x%x, from 0x%x\n", (cast(net_packet*)data.ptr).type, from.id);
	}
}
