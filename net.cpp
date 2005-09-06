// Net: the interface between network protocols and devices.

#include <os.h>
#include <diag.h>
#include <io.h>
#include <string.h>
#include <malloc.h>

#include "net.h"
#include "list.hpp"


const mac_addr_t broadcast_mac = { { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF } };

struct protocol_t
{
	pid_t owner;
	unsigned short protocol;
};

static bool operator==( const protocol_t& one, const unsigned short two )
{
	return (one.protocol == two);
}

struct device_t
{
	pid_t owner;
	mac_addr_t mac_addr;
	char device_name[8];
};

static bool operator==( const device_t& one, const mac_addr_t& two )
{
	return (one.mac_addr == two);
}

list<protocol_t> protocol_list;
list<device_t> device_list;




////////////////////////////////////////////////////////////////////////////
// these functions build and send device_summary structs to the protocols //
////////////////////////////////////////////////////////////////////////////

// count the devices
static size_t device_count( void )
{
	int i = 0;
	_listNode<device_t>* Node = device_list.GetNodes();
	while( Node )
	{
		Node = Node->next;
		i++;
	}
	return i;
}

// build the ds
static device_summary* build_ds( int dcount )
{
	device_summary* ds = (device_summary*)malloc( ( sizeof( device_summary ) + dcount * sizeof( device_summary::Device )) );
	
	ds->device_count = dcount;
	_listNode<device_t>* Node = device_list.GetNodes();
	
	for( int j = 0 ; j < dcount ; j++ )
	{
		memcpy( ds->devices[j].device_name, Node->data.device_name, sizeof( char[8] ) );
		memcpy( &ds->devices[j].mac_addr, &Node->data.mac_addr, sizeof( mac_addr_t ) );
		Node = Node->next;
	}
	
	return ds;
}

// send the ds to one process (protocol)
static void send_ds_to( pid_t to )
{
	size_t dcount = device_count();
	device_summary* ds = build_ds( dcount );
	
	post_ipc( to, CODE_net_device_summary, ds, ( sizeof( device_summary ) + dcount * sizeof( device_summary::Device )), NULL ,0 );
	
	free( ds );
}

// send the ds to all protocols
static void send_ds_to_all( void )
{
	size_t dcount = device_count();
	device_summary* ds = build_ds( dcount );
	
	
	_listNode<protocol_t>* Node = protocol_list.GetNodes();
	while( Node )
	{
		post_ipc( Node->data.owner, CODE_net_device_summary, ds, ( sizeof( device_summary ) + dcount * sizeof( device_summary::Device )), NULL ,0 );
		Node = Node->next;
	}
	
	free( ds );
}




///////////////////////////////////////////////////////////////
// protocol and device registration/unregistration functions //
///////////////////////////////////////////////////////////////

// protocol wants to add itself to net
static void protocol_register( net_protocol_register_t* msg, pid_t sender )
{
	// TODO: Auth the sender
	
	// check if proto is already owned
	if( protocol_list.Find(msg->protocol) != NULL )
	{
		dprintf( "NET: 0x%x attempted to register already registered protocol 0x%x \n", sender, msg->protocol );
		
		// send response (fail)
		net_reply_t reply = { 0 };
		post_ipc( sender, CODE_net_protocol_register, &reply, sizeof( reply ), NULL, 0 );
		return;
	}
	dprintf( "NET: 0x%x registered protocol 0x%x \n", sender, msg->protocol );
	
	// set protocol owner to sender
	protocol_t proto = { sender, msg->protocol };
	protocol_list.Add( proto );
	
	// send response (success=1)
	net_reply_t reply = { 1 };
	post_ipc( sender, CODE_net_protocol_register, &reply, sizeof( reply ), NULL, 0 );
	
	// propagate devices to protocol
	send_ds_to( sender );
}

// protocol wants to remove itself from net
static void protocol_unregister( net_protocol_unregister_t* msg, pid_t sender )
{
	// check if proto is owned by sender
	protocol_t* proto = protocol_list.Find( msg->protocol );
	if( !proto || proto->owner != sender )
	{
		dprintf( "NET: 0x%x does not own protocol 0x%x but attempted to unregister it \n", sender, msg->protocol );
		
		// send response (fail)
		net_reply_t reply = { 0 };
		post_ipc( sender, CODE_net_protocol_unregister, &reply, sizeof( reply ), NULL, 0 );
		return;
	}
	
	// remove protocol
	protocol_list.Remove( msg->protocol );
	
	// send response (success=1)
	net_reply_t reply = { 1 };
	post_ipc( sender, CODE_net_protocol_unregister, &reply, sizeof( reply ), NULL, 0 );
}

// device wants to add itself to net
static void device_register( net_device_register_t* msg, pid_t sender )
{
	// TODO: Auth the sender
	
	// check if mac address is already known
	if( device_list.Find( msg->mac_addr ) != NULL )
	{
		dprintf( "NET: 0x%x attempted to register already registered mac address %x:%x:%x:%x:%x:%x \n", sender, msg->mac_addr.mac[0], msg->mac_addr.mac[1], msg->mac_addr.mac[2], msg->mac_addr.mac[3], msg->mac_addr.mac[4], msg->mac_addr.mac[5] );
		
		// send response (fail)
		net_reply_t reply = { 0 };
		post_ipc( sender, CODE_net_device_register, &reply, sizeof( reply ), NULL, 0 );
		return;
	}
	dprintf( "NET: 0x%x registered mac address %x:%x:%x:%x:%x:%x \n", sender, msg->mac_addr.mac[0], msg->mac_addr.mac[1], msg->mac_addr.mac[2], msg->mac_addr.mac[3], msg->mac_addr.mac[4], msg->mac_addr.mac[5] );
	
	// remember the device (it has no name yet: the message doesn't carry one)
	device_t dev;
	memset( &dev, 0, sizeof( dev ) );
	dev.owner = sender;
	dev.mac_addr = msg->mac_addr;
	device_list.Add( dev );
	
	// send response (success=1)
	net_reply_t reply = { 1 };
	post_ipc( sender, CODE_net_device_register, &reply, sizeof( reply ), NULL, 0 );
	
	// propagate changes to protocols
	send_ds_to_all();
}

// device wants to remove itself from net
static void device_unregister( net_device_unregister_t* msg, pid_t sender )
{
	// check if device is owned by sender
	device_t* dev = device_list.Find( msg->mac_addr );
	if( !dev || dev->owner != sender )
	{
		dprintf( "NET: 0x%x does not own mac address %x:%x:%x:%x:%x:%x but attempted to unregister it \n", sender, msg->mac_addr.mac[0], msg->mac_addr.mac[1], msg->mac_addr.mac[2], msg->mac_addr.mac[3], msg->mac_addr.mac[4], msg->mac_addr.mac[5] );
		
		// send response (fail)
		net_reply_t reply = { 0 };
		post_ipc( sender, CODE_net_device_unregister, &reply, sizeof( reply ), NULL, 0 );
		return;
	}
	
	// remove device
	device_list.Remove( msg->mac_addr );
	
	// send response (success=1)
	net_reply_t reply = { 1 };
	post_ipc( sender, CODE_net_device_unregister, &reply, sizeof( reply ), NULL, 0 );
	
	// propagate changes to protocols
	send_ds_to_all();
}




//////////////////////////////////////////////////////////
// send and recieve functions for devices and protocols //
//////////////////////////////////////////////////////////

// net recieved a frame from device
static void device_recieved_frame( net_device_recieved_frame_t* msg, pid_t sender )
{
	// check mac address against sender's pid
	device_t* dev = device_list.Find( msg->source_addr );
	if( !dev || dev->owner != sender )
	{
		dprintf( "NET: 0x%x does not own device with mac address %x:%x:%x:%x:%x:%x but attempted to send a packet from it \n", sender, msg->source_addr.mac[0], msg->source_addr.mac[1], msg->source_addr.mac[2], msg->source_addr.mac[3], msg->source_addr.mac[4], msg->source_addr.mac[5] );
		return;
	}
	
	// send to protocol
	protocol_t* proto = protocol_list.Find( msg->protocol );
	if( proto != NULL )
	{
		post_ipc( proto->owner, CODE_net_protocol_send_frame, msg, sizeof( net_device_recieved_frame_t ) + msg->data_length, NULL, 0 );
	}
}

// net recieved a packet from a protocol
static void protocol_recieved_packet( net_protocol_recieved_packet_t* msg, pid_t sender )
{
	// check protocol against sender
	protocol_t* proto = protocol_list.Find( msg->protocol );
	if( !proto || proto->owner != sender )
	{
		dprintf( "NET: 0x%x does not own proto 0x%x but attempted to send a packet from it \n", sender, msg->protocol );
		return;
	}
	
	// find device to send to (from mac passed by protocol), and send frame to that device
	
	// check broadcast address
	if( msg->source_addr == broadcast_mac )
	{
		// broadcast; send to all network devices
		_listNode<device_t>* Node = device_list.GetNodes();
		while( Node )
		{
			post_ipc( Node->data.owner, CODE_net_device_send_packet, msg, sizeof( net_protocol_recieved_packet_t ) + msg->data_length, NULL, 0 );
			Node = Node->next;
		}
	}
	else
	{
		device_t* dev = device_list.Find( msg->source_addr );
		if( dev != NULL )
		{
			post_ipc( dev->owner, CODE_net_device_send_packet, msg, sizeof( net_protocol_recieved_packet_t ) + msg->data_length, NULL, 0 );
		}
	}
}




void entry( void )	// (declared extern "C" in os.h)
{
	set_ipc_name("NET");
	dprintf( "NET started \n" );
	
	char* buffer = (char*)malloc(16384);
	while( 1 )
	{
		ipc_mesg ipc_in = {};
		ipc_in.to = INVALID_PID;
		ipc_in.copy_data = buffer;
		ipc_in.copy_length = 16384;
		receive_ipc( &ipc_in );
		pid_t sender = ipc_in.to;
		
		switch( ipc_in.message )
		{
		case CODE_net_protocol_register:
			protocol_register( (net_protocol_register_t*)buffer, sender );
			break;
			
		case CODE_net_protocol_unregister:
			protocol_unregister( (net_protocol_unregister_t*)buffer, sender );
			break;
			
		case CODE_net_device_register:
			device_register( (net_device_register_t*)buffer, sender );
			break;
			
		case CODE_net_device_unregister:
			device_unregister( (net_device_unregister_t*)buffer, sender );
			break;
			
		case CODE_net_device_recieved_frame:
			device_recieved_frame( (net_device_recieved_frame_t*)buffer, sender );
			break;
			
		case CODE_net_protocol_recieved_packet:
			protocol_recieved_packet( (net_protocol_recieved_packet_t*)buffer, sender );
			break;
			
		default:
			dprintf( "NET: recieved bad ipc 0x%x from 0x%x \n", (unsigned int)ipc_in.message, sender );
			break;
		}
	}
}
