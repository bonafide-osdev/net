#ifndef _HEADER_NET_
#define _HEADER_NET_

#ifdef __cplusplus
extern "C"
{
#endif // def __cplusplus

#define CODE_net_protocol_message_base (0x4E455400)

#define CODE_net_protocol_register (CODE_net_protocol_message_base + 1)

#define CODE_net_protocol_unregister (CODE_net_protocol_message_base + 2)

#define CODE_net_device_register (CODE_net_protocol_message_base + 3)

#define CODE_net_device_unregister (CODE_net_protocol_message_base + 4)

#define CODE_net_device_recieved_frame (CODE_net_protocol_message_base + 5)
#define CODE_net_protocol_send_frame (CODE_net_protocol_message_base + 5)

#define CODE_net_protocol_recieved_packet (CODE_net_protocol_message_base + 6)
#define CODE_net_device_send_packet (CODE_net_protocol_message_base + 6)

#define CODE_net_device_summary (CODE_net_protocol_message_base + 7)

struct mac_addr_t
{
	unsigned char mac[6];
};

// generic reply message
typedef struct net_reply_s
{
	int success; // 1 on success, 0 on fail
} net_reply_t;




// protocol wants to add itself to net
typedef struct net_protocol_register_s
{
	unsigned short protocol;
} net_protocol_register_t;

// protocol wants to remove itself from net
typedef struct net_protocol_unregister_s
{
	unsigned short protocol;
} net_protocol_unregister_t;




// device wants to add itself to net
typedef struct net_device_register_s
{
	mac_addr_t mac_addr;
} net_device_register_t;

// device wants to remove itself from net
typedef struct net_device_unregister_s
{
	mac_addr_t mac_addr;
} net_device_unregister_t;




// net recieved a frame from device
typedef struct net_device_recieved_frame_s
{
	unsigned short protocol;
	mac_addr_t source_addr; // remote
	mac_addr_t dest_addr; // local
	int data_length;
	char data[];
} net_device_recieved_frame_t;
typedef net_device_recieved_frame_t net_protocol_send_frame_t;




// net recieves a packet from protocol
typedef struct net_protocol_recieved_packet_s
{
	unsigned short protocol;
	mac_addr_t source_addr; // local
	mac_addr_t dest_addr; // remote
	int data_length;
	char data[];
} net_protocol_recieved_packet_t;
typedef net_protocol_recieved_packet_t net_device_send_packet_t;




typedef struct
{
	int device_count;
	struct Device
	{
		char device_name[8];
		mac_addr_t mac_addr;
	} devices[];
} device_summary;




#ifdef __cplusplus
}; // <--- extern "C"

inline bool operator== ( const mac_addr_t& one, const mac_addr_t& two )
{
	for( int i = 0 ; i < 6 ; i++ )
	{
		if( one.mac[i] != two.mac[i] )
			return false;
	}
	return true;
}

inline bool operator!= ( const mac_addr_t& one, const mac_addr_t& two )
{
	return !(one == two);
}

#endif // def __cplusplus

#endif //ndef _HEADER_NET_
