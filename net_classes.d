//              ---- net_classes.d ----
// this source code (making up part of the net engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

module net_classes;

// (each has a file of its own)
public import app : app;
public import device : device;
public import protocol : protocol;

/// Everything that we know about
struct net_system_c
{
	device[] devices;
	protocol[] protocols;
	app[] apps;
}

__gshared net_system_c net_system;
