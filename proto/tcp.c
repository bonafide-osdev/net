//              ---- tcp.c ----
// this source code (making up part of the NET engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we implement TCP here

// (RFC 9293 says how it works, 5681 and 6582 how fast to send, and 6298 when to say it again)

#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/diag.h"

#include "../net.h"
#include "tcp.h"

#define BUFFER 0x8000 // how much is kept each way (a window can't be more than 0xFFFF)
#define OUR_MSS 1460 // the most data in a packet: what fits on ethernet
#define DEFAULT_MSS 536 // theirs, if they don't say
#define EARLY_MAX 8 // how many separate parts can come before what they're after
#define FIRST_FREE 49152 // (the ports from here are for whoever wants one)

// Times (in 100ths of a second)
#define RESEND_FIRST 100
#define RESEND_MIN 20 // (we only look ten times a second, and so could they)
#define RESEND_MAX 6000
#define OLD_PACKETS 3000 // how long packets could still be on their way after it's over

#define TRIES 10 // how often something's sent, before they're lost
#define TRIES_OPEN 5 // (the same, before there's a connection)

enum state {
	listening, // (none of the others are, so they all have a their_ip)
	syn_sent,
	syn_received,
	established,
	fin_wait, // we've finished, but they haven't said that they know
	fin_wait_2, // they have, but haven't finished
	close_wait, // they've finished
	closing, // both have, and they haven't said that they know that we have
	last_ack, // (the same, but they were first)
	time_wait, // it's over, but there could still be packets
	closed,
};

struct part {
	u32 from, to;
};

struct tcp {
	struct tcp *next;
	enum state state;
	tcp_status status;
	void *owner; // (NULL: nobody wants it)
	size_t device;
	u32 our_ip, their_ip;
	u16 our_port, their_port;

	// A listener's
	size_t max; // how many can wait for it to accept them
	// and one of those that are
	struct tcp *listener;

	// What we send. The numbers are of bytes: a connection's first one is random, and
	// its start and end (SYN and FIN) have one each
	u8 *out; // what they haven't said that they've had, from una
	size_t out_first, out_length;
	bool finish; // is there a FIN after it ?
	u32 una; // the first that they haven't had
	u32 nxt; // the next to send
	u32 max_sent; // (nxt can go back, if some were lost)
	u32 window; // how many they have room for, from una
	u32 window_seq, window_ack; // which packet said so
	u32 biggest_window;
	u32 mss;
	u32 congestion; // how many the network can have, as far as we know
	u32 slow; // once it's this many, add them slowly
	u32 same; // how often they've said that they don't have una, but have got something
	bool recovering; // some were lost, and they haven't had all of what was sent before that
	u32 recover; // (which was up to here)
	// When to send it again
	u64 resend; // (0: there's nothing to)
	u32 patience;
	u32 tries;
	bool timing; // are we waiting to see how long this one takes ?
	u32 timed;
	u64 timed_from;
	int average, varies; // how long it does: 8 and 4 times (0: we don't know)

	// What they send
	u8 *in; // what the owner hasn't read, and what's come early
	size_t in_first, in_length;
	u32 rcv; // the next that we haven't had
	u32 told; // the end of the window that they know about
	struct part early[EARLY_MAX]; // (they aren't in order)
	size_t early_count;
	bool their_finish; // we've had their FIN
};

static struct tcp *all = NULL;

static inline int after(u32 a, u32 b){ // (how much a is after b. They go around)
	return (int)(a - b);
}

static u64 now(void){
	u64 time;
	get_time(&time);
	return time;
}

#define FIN 1
#define SYN 2
#define RST 4
#define PSH 8
#define ACK 16

// ---- sending

static union {
	struct {
		pseudo_ip ip;
		net_tcp tcp;
		u8 data[4 + OUR_MSS];
	} p;
	u16 align;
} packet;

// Send what's in packet, which has this much after the header
static bool send_packet(size_t id, u32 our_ip, u32 their_ip, size_t length){
	const size_t size = sizeof(net_tcp) + length;
	packet.p.ip = (pseudo_ip){ .sip = htonl(our_ip), .dip = htonl(their_ip), .proto = IP_TYPE_TCP, .length = htons(size) };
	packet.p.tcp.checksum = 0;
	packet.p.tcp.checksum = onescomp(&packet, sizeof(pseudo_ip) + size);
	return send_ip_from(id, our_ip, &packet.p.tcp, size, their_ip, IP_TYPE_TCP);
}

static bool have_said; // has anything told them what we've had ?

// Send some of what's in out (from seq), or nothing
static void send(struct tcp *t, u32 seq, size_t length, u8 flags){
	const u32 room = BUFFER - t->in_length;
	size_t options = 0;
	packet.p.tcp = (net_tcp){
		.sport = htons(t->our_port),
		.dport = htons(t->their_port),
		.seq = htonl(seq),
		.ack = (flags & ACK) ? htonl(t->rcv) : 0,
		.window = htons(room),
	};
	if(flags & SYN){
		const u8 mss[4] = { 2, 4, OUR_MSS >> 8, OUR_MSS & 0xFF };
		memcpy(packet.p.data, mss, sizeof(mss));
		options = sizeof(mss);
	}
	packet.p.tcp.header = (sizeof(net_tcp) + options) / 4 << 4;
	if(length > 0){
		const size_t from = (t->out_first + (seq - t->una)) % BUFFER;
		const size_t part = (length < BUFFER - from) ? length : BUFFER - from;
		memcpy(packet.p.data + options, &t->out[from], part);
		memcpy(packet.p.data + options + part, t->out, length - part);
		flags |= PSH;
	}
	packet.p.tcp.flags = flags;
	send_packet(t->device, t->our_ip, t->their_ip, options + length); // (if it can't be, it's as if it was lost)
	t->told = t->rcv + room;
	have_said = true;
}

static void send_ack(struct tcp *t){
	send(t, t->nxt, 0, ACK);
}

// Tell whoever sent this that there's nothing here
static void send_reset(size_t id, u32 our_ip, u32 their_ip, const net_tcp *to, size_t length){
	if(to->flags & RST){
		return;
	}
	const u16 sport = to->dport, dport = to->sport; // (to could be in packet)
	const u32 seq = to->ack;
	const bool has_ack = to->flags & ACK;
	const u32 end = ntohl(to->seq) + length + ((to->flags & SYN) != 0) + ((to->flags & FIN) != 0);
	packet.p.tcp = (net_tcp){
		.sport = sport,
		.dport = dport,
		.header = sizeof(net_tcp) / 4 << 4,
		.seq = has_ack ? seq : 0,
		.ack = has_ack ? 0 : htonl(end),
		.flags = has_ack ? RST : RST | ACK,
	};
	send_packet(id, our_ip, their_ip, 0);
}

static void start_timer(struct tcp *t){
	t->resend = now() + t->patience;
}

// How much data can go in one packet, from here ?
static size_t next_size(const struct tcp *t, u32 seq){
	const size_t left = t->out_length - (seq - t->una);
	return (left < t->mss) ? left : t->mss;
}

// Has our FIN been sent (if there is one) ? It's after all of the data
static bool fin_sent(const struct tcp *t){
	return after(t->nxt, t->una + t->out_length) > 0;
}

static void sent(struct tcp *t, size_t length){
	if(!t->timing && t->nxt == t->max_sent){ // (if it's sent twice, we don't know which one they got)
		t->timing = true;
		t->timed = t->nxt;
		t->timed_from = now();
	}
	t->nxt += length;
	if(after(t->nxt, t->max_sent) > 0){
		t->max_sent = t->nxt;
	}
	if(t->resend == 0){
		start_timer(t);
	}
}

// Send what there's room for
static void output(struct tcp *t){
	if(t->state < established || t->state >= time_wait || t->state == fin_wait_2){
		return;
	}
	const u32 window = (t->window < t->congestion) ? t->window : t->congestion;
	while(!fin_sent(t)){
		const u32 there = t->nxt - t->una; // (that they haven't said they've had)
		const size_t left = t->out_length - there;
		size_t length = next_size(t, t->nxt);
		const u32 room = (window > there) ? window - there : 0;
		if(length > room){
			// (small packets are a waste, if there'll be more room soon)
			if(room < t->mss && room < t->biggest_window / 2 && there > 0){
				break;
			}
			length = room;
		}
		const bool last = (t->finish && length == left);
		if(length == 0 && !last){
			break;
		}
		if(length < t->mss && there > 0 && !last){
			break; // (and so are these, when there could be more to send with it once they answer)
		}
		send(t, t->nxt, length, last ? ACK | FIN : ACK);
		sent(t, length + last);
	}
	if(t->out_length > 0 && t->window == 0 && t->resend == 0){
		start_timer(t); // (they'll say when there's room, but that could get lost. So we have to ask)
	}
}

// ---- connections

static void free_buffers(struct tcp *t){
	free(t->out);
	free(t->in);
	t->out = t->in = NULL;
	t->out_length = t->in_length = 0;
	t->early_count = 0;
}

static struct tcp *create(void){
	struct tcp *t = calloc(1, sizeof(struct tcp));
	if(t != NULL){
		t->next = all;
		all = t;
	}
	return t;
}

static bool get_buffers(struct tcp *t){
	t->out = malloc(BUFFER);
	t->in = malloc(BUFFER);
	return t->out != NULL && t->in != NULL;
}

// (tcp_check frees these, so that nothing's using it)
static void done(struct tcp *t){
	t->state = closed;
	t->resend = 0;
}

static void news(const struct tcp *t){
	if(t->owner != NULL){
		tcp_news(t->owner);
	}
}

static void failed(struct tcp *t, tcp_status why){
	t->status = why;
	done(t);
	news(t);
}

static void wait_for_old(struct tcp *t){
	t->state = time_wait;
	t->resend = now() + OLD_PACKETS;
	if(t->owner == NULL){
		free_buffers(t);
	}
}

// The first number of a connection. (If others can guess it, they can pretend to be someone else)
static u32 first_number(const struct tcp *t){
	static u64 secret = 0;
	if(secret == 0){
		secret = __builtin_ia32_rdtsc() * 0x9E3779B97F4A7C15 | 1;
	}
	u64 h = secret ^ ((u64)t->our_ip << 32 | t->their_ip);
	for(int i = 0; i < 2; i++){
		h = (h ^ h >> 32) * 0xD6E8FEB86659FD93;
		h ^= (u64)t->our_port << 16 | t->their_port;
	}
	h = (h ^ h >> 32) * 0xD6E8FEB86659FD93;
	return (u32)(h >> 32) + (u32)now() * 2500; // (as the same one can't start where the last did)
}

static struct tcp *find(u32 our_ip, u16 our_port, u32 their_ip, u16 their_port){
	for(struct tcp *t = all; t != NULL; t = t->next){
		if(t->state != listening && t->state != closed && t->our_port == our_port && t->their_port == their_port
		   && t->our_ip == our_ip && t->their_ip == their_ip){
			return t;
		}
	}
	return NULL;
}

static struct tcp *find_listener(u16 port){
	for(struct tcp *t = all; t != NULL; t = t->next){
		if(t->state == listening && t->our_port == port){
			return t;
		}
	}
	return NULL;
}

static u16 free_port(void){
	static u32 last = 0;
	if(last == 0){
		last = 1 + __builtin_ia32_rdtsc() % (0x10000 - FIRST_FREE);
	}
	for(u32 i = 0; i <= 0xFFFF - FIRST_FREE; i++){
		const u16 port = FIRST_FREE + last;
		last = (last + 1) % (0x10000 - FIRST_FREE);
		const struct tcp *t = all;
		while(t != NULL && t->our_port != port){
			t = t->next;
		}
		if(t == NULL){
			return port;
		}
	}
	return 0;
}

static void start_sending(struct tcp *t){
	t->una = t->nxt = t->max_sent = first_number(t);
	t->patience = RESEND_FIRST;
	t->slow = 0xFFFF;
	t->mss = DEFAULT_MSS;
}

struct tcp *tcp_connect(u32 ip, u16 port, void *owner){
	size_t device;
	u32 ours;
	if(port == 0 || ip == 0 || ip == IP_EVERYONE || !find_way(ip, &device, &ours)){
		return NULL;
	}
	struct tcp *t = create();
	if(t == NULL){
		return NULL;
	}
	t->our_port = free_port();
	if(t->our_port == 0 || !get_buffers(t)){
		done(t);
		return NULL;
	}
	t->owner = owner;
	t->device = device;
	t->our_ip = ours;
	t->their_ip = ip;
	t->their_port = port;
	t->state = syn_sent;
	start_sending(t);
	send(t, t->nxt, 0, SYN);
	sent(t, 1);
	return t;
}

struct tcp *tcp_listen(u16 port, size_t max, void *owner, bool *in_use){
	*in_use = (port != 0 && find_listener(port) != NULL);
	if(port == 0){
		port = free_port();
	}
	struct tcp *t = (*in_use || port == 0) ? NULL : create();
	if(t != NULL){
		t->state = listening;
		t->status = tcp_open;
		t->our_port = port;
		t->max = max;
		t->owner = owner;
	}
	return t;
}

// (the oldest, and they're added at the front)
static struct tcp *next_waiting(const struct tcp *listener){
	struct tcp *found = NULL;
	for(struct tcp *t = all; t != NULL; t = t->next){
		if(t->listener == listener && t->status == tcp_open && t->state != closed){
			found = t;
		}
	}
	return found;
}

bool tcp_waiting(const struct tcp *listener){
	return next_waiting(listener) != NULL;
}

struct tcp *tcp_accept(struct tcp *listener, void *owner){
	struct tcp *t = next_waiting(listener);
	if(t != NULL){
		t->listener = NULL;
		t->owner = owner;
	}
	return t;
}

tcp_status tcp_get_status(const struct tcp *t){
	return t->status;
}

u16 tcp_our_port(const struct tcp *t){
	return t->our_port;
}

void tcp_addresses(const struct tcp *t, u32 *our_ip, u32 *their_ip, u16 *their_port){
	*our_ip = t->our_ip;
	*their_ip = t->their_ip;
	*their_port = t->their_port;
}

bool tcp_may_write(const struct tcp *t){
	return (t->state == established || t->state == close_wait) && !t->finish;
}

size_t tcp_can_write(const struct tcp *t){
	return tcp_may_write(t) ? BUFFER - t->out_length : 0;
}

size_t tcp_write(struct tcp *t, const void *data, size_t length){
	const size_t room = tcp_can_write(t);
	if(length > room){
		length = room;
	}
	const size_t to = (t->out_first + t->out_length) % BUFFER;
	const size_t part = (length < BUFFER - to) ? length : BUFFER - to;
	if(length > 0){
		memcpy(&t->out[to], data, part);
		memcpy(t->out, (const u8 *)data + part, length - part);
		t->out_length += length;
		output(t);
	}
	return length;
}

size_t tcp_can_read(const struct tcp *t){
	return t->in_length;
}

bool tcp_read_all(const struct tcp *t){
	return t->in_length == 0 && (t->their_finish || t->state == closed);
}

size_t tcp_read(struct tcp *t, void *to, size_t max){
	const size_t length = (t->in_length < max) ? t->in_length : max;
	const size_t part = (length < BUFFER - t->in_first) ? length : BUFFER - t->in_first;
	if(length > 0){
		memcpy(to, &t->in[t->in_first], part);
		memcpy((u8 *)to + part, t->in, length - part);
		t->in_first = (t->in_first + length) % BUFFER;
		t->in_length -= length;
		// Tell them that there's room, once it's enough for them to use
		const u32 more = t->rcv + (BUFFER - t->in_length) - t->told;
		if(!t->their_finish && t->state >= established && t->state < time_wait && more >= 2 * OUR_MSS
		   && (more >= BUFFER / 2 || after(t->told, t->rcv) < 2 * OUR_MSS)){
			send_ack(t);
		}
	}
	return length;
}

void tcp_finish(struct tcp *t){
	if(t->finish){
		return;
	}
	if(t->state == established || t->state == syn_received){
		t->finish = true;
		if(t->state == established) t->state = fin_wait;
	}else if(t->state == close_wait){
		t->finish = true;
		t->state = last_ack;
	}
	output(t);
}

static void abandon(struct tcp *t){
	if(t->state >= syn_received && t->state < time_wait){
		send(t, t->nxt, 0, RST | ACK);
	}
	done(t);
}

void tcp_close(struct tcp *t){
	t->owner = NULL;
	if(t->state == listening){
		for(struct tcp *w = all; w != NULL; w = w->next){
			if(w->listener == t){
				w->listener = NULL;
				abandon(w);
			}
		}
		done(t);
	}else if(t->state == syn_sent){
		done(t);
	}else if(t->in_length > 0){
		abandon(t); // (what they sent wasn't all read, and they should know)
	}else if(t->state == time_wait){
		free_buffers(t);
	}else if(t->state != closed){
		tcp_finish(t);
		if(t->state == fin_wait_2){
			t->resend = now() + OLD_PACKETS; // (or it could be for ever)
		}
	}
}

// ---- receiving

// How long did that one take ? So how long should we wait for one ?
static void measure(struct tcp *t){
	const int took = now() - t->timed_from;
	t->timing = false;
	if(t->average == 0){
		t->average = took * 8 + 1;
		t->varies = took * 2;
	}else{
		int out = took - t->average / 8;
		t->average += out;
		if(t->average <= 0) t->average = 1;
		if(out < 0) out = -out;
		t->varies += out - t->varies / 4;
	}
	const u32 patience = t->average / 8 + (t->varies > 10 ? t->varies : 10);
	t->patience = (patience < RESEND_MIN) ? RESEND_MIN : (patience > RESEND_MAX) ? RESEND_MAX : patience;
}

// Send the first that they don't have again
static void resend_first(struct tcp *t){
	const size_t length = next_size(t, t->una);
	const bool last = (t->finish && length == t->out_length && after(t->max_sent, t->una + length) > 0);
	t->timing = false;
	send(t, t->una, length, last ? ACK | FIN : ACK);
	start_timer(t);
}

static void lost_some(struct tcp *t){
	const u32 there = t->max_sent - t->una;
	t->slow = (there / 2 > 2 * t->mss) ? there / 2 : 2 * t->mss;
}

// They've had up to ack. (It's between una and max_sent)
static void had(struct tcp *t, u32 ack){
	u32 bytes = ack - t->una;
	if(t->timing && after(ack, t->timed) > 0){
		measure(t);
	}
	const bool our_fin = (t->finish && bytes > t->out_length);
	const size_t data = (t->state < established) ? 0 : our_fin ? t->out_length : bytes; // (a SYN isn't data)
	t->out_first = (t->out_first + data) % BUFFER;
	t->out_length -= data;
	t->una = ack;
	if(after(t->una, t->nxt) > 0){
		t->nxt = t->una;
	}
	t->tries = 0;
	t->same = 0;
	if(t->recovering && after(ack, t->recover) < 0){
		resend_first(t); // (there was another one lost)
		t->congestion = (t->congestion > bytes) ? t->congestion - bytes + t->mss : t->mss;
	}else if(t->recovering){
		t->recovering = false;
		t->congestion = t->slow;
	}else if(t->congestion < t->slow){
		t->congestion += (bytes < t->mss) ? bytes : t->mss;
	}else{
		const u32 more = t->mss * t->mss / t->congestion;
		t->congestion += (more > 0) ? more : 1;
	}
	if(t->congestion > 0xFFFF){
		t->congestion = 0xFFFF;
	}
	t->resend = 0;
	if(t->una != t->max_sent){
		start_timer(t);
	}
	if(our_fin){
		if(t->state == fin_wait){
			t->state = fin_wait_2;
			if(t->owner == NULL) t->resend = now() + OLD_PACKETS;
		}else if(t->state == closing){
			wait_for_old(t);
		}else if(t->state == last_ack){
			done(t);
		}
	}
}

// What they say that they have, and have room for. false: it isn't about this connection
static bool new_ack(struct tcp *t, const net_tcp *tcp, size_t length){
	const u32 ack = ntohl(tcp->ack), seq = ntohl(tcp->seq), window = ntohs(tcp->window);
	if(after(ack, t->max_sent) > 0){
		send_ack(t);
		return false;
	}
	const bool same_window = (window == t->window), was_full = (t->window == 0);
	if(after(ack, t->una) >= 0 && (after(seq, t->window_seq) > 0 || (seq == t->window_seq && after(ack, t->window_ack) >= 0))){
		t->window = window;
		t->window_seq = seq;
		t->window_ack = ack;
		if(window > t->biggest_window) t->biggest_window = window;
	}
	if(was_full){ // (they're still there, whether or not there's room now)
		t->tries = 0;
		if(t->window > 0 && t->out_length > 0){
			t->nxt = t->una; // (they mightn't have kept what we asked with)
			t->patience = RESEND_FIRST;
			t->resend = 0;
		}
	}
	if(after(ack, t->una) > 0){
		had(t, ack);
	}else if(ack == t->una && length == 0 && same_window && !(tcp->flags & FIN) && t->max_sent != t->una && t->window > 0){
		// They have something that's after what they don't
		t->same++;
		if(t->recovering){
			t->congestion += t->mss;
		}else if(t->same == 3){
			lost_some(t);
			t->recovering = true;
			t->recover = t->max_sent;
			resend_first(t);
			t->congestion = t->slow + 3 * t->mss;
		}
	}
	return true;
}

// Remember that this has come, with whatever it meets
static void add_early(struct tcp *t, u32 from, u32 to){
	for(size_t i = 0; i < t->early_count;){
		const struct part p = t->early[i];
		if(after(p.from, to) <= 0 && after(from, p.to) <= 0){
			if(after(p.from, from) < 0) from = p.from;
			if(after(p.to, to) > 0) to = p.to;
			t->early[i] = t->early[--t->early_count];
			i = 0; // (it could meet one that it didn't)
		}else{
			i++;
		}
	}
	if(t->early_count < EARLY_MAX){
		t->early[t->early_count++] = (struct part){ from, to };
	} // (or they'll send it again)
}

// Some data, which could be old, early, or more than there's room for
static void new_data(struct tcp *t, u32 seq, const u8 *data, size_t length){
	const int old = after(t->rcv, seq);
	if(old > 0){
		if((size_t)old >= length){
			return;
		}
		data += old;
		length -= old;
		seq = t->rcv;
	}
	const size_t ahead = seq - t->rcv, room = BUFFER - t->in_length;
	if(ahead >= room){
		return;
	}
	if(length > room - ahead){
		length = room - ahead;
	}
	const size_t to = (t->in_first + t->in_length + ahead) % BUFFER;
	const size_t part = (length < BUFFER - to) ? length : BUFFER - to;
	memcpy(&t->in[to], data, part);
	memcpy(t->in, data + part, length - part);
	add_early(t, seq, seq + length);
	for(size_t i = 0; i < t->early_count; i++){
		if(t->early[i].from == t->rcv){
			t->in_length += t->early[i].to - t->rcv;
			t->rcv = t->early[i].to;
			t->early[i] = t->early[--t->early_count];
			break; // (none of the others meet it)
		}
	}
}

static void new_fin(struct tcp *t){
	t->rcv++;
	t->their_finish = true;
	switch(t->state){
		case established:
			t->state = close_wait;
			break;
		case fin_wait:
			t->state = closing;
			break;
		case fin_wait_2:
			wait_for_old(t);
			break;
		default:
			break;
	}
}

// (the one option that we know)
static void read_mss(struct tcp *t, const net_tcp *tcp){
	const u8 *option = (const u8 *)(tcp + 1), *end = (const u8 *)tcp + (tcp->header >> 4) * 4;
	while(option < end && *option != 0){
		if(*option == 1){
			option++;
			continue;
		}
		if(end - option < 2 || option[1] < 2 || option[1] > end - option){
			break;
		}
		if(option[0] == 2 && option[1] == 4){
			const u32 mss = option[2] << 8 | option[3];
			t->mss = (mss < 64) ? 64 : (mss > OUR_MSS) ? OUR_MSS : mss;
		}
		option += option[1];
	}
	t->congestion = 4 * t->mss;
}

static void opened(struct tcp *t){
	t->state = established;
	t->status = tcp_open;
	if(t->finish){
		t->state = fin_wait;
	}
}

// Somebody wants to connect
static void new_connection(struct tcp *listener, size_t id, u32 sip, u32 dip, const net_tcp *tcp){
	size_t count = 0;
	for(const struct tcp *t = all; t != NULL; t = t->next){
		count += (t->listener == listener && t->state != closed);
	}
	struct tcp *t = (count < listener->max) ? create() : NULL;
	if(t == NULL){
		return; // (they'll try again)
	}
	if(!get_buffers(t)){
		done(t);
		return;
	}
	t->listener = listener;
	t->device = id;
	t->our_ip = dip;
	t->their_ip = sip;
	t->our_port = ntohs(tcp->dport);
	t->their_port = ntohs(tcp->sport);
	t->state = syn_received;
	start_sending(t);
	read_mss(t, tcp);
	t->rcv = ntohl(tcp->seq) + 1;
	t->window = t->biggest_window = ntohs(tcp->window);
	t->window_seq = ntohl(tcp->seq);
	send(t, t->nxt, 0, SYN | ACK);
	sent(t, 1);
}

// The answer to our SYN
static void new_answer(struct tcp *t, const net_tcp *tcp){
	const bool ours = (tcp->flags & ACK) && ntohl(tcp->ack) == t->nxt;
	if((tcp->flags & ACK) && !ours){
		send_reset(t->device, t->our_ip, t->their_ip, tcp, 0); // (it's from an old connection)
	}else if(tcp->flags & RST){
		if(ours) failed(t, tcp_refused);
	}else if(tcp->flags & SYN){
		read_mss(t, tcp);
		t->rcv = ntohl(tcp->seq) + 1;
		t->window = t->biggest_window = ntohs(tcp->window);
		t->window_seq = ntohl(tcp->seq);
		t->window_ack = ntohl(tcp->ack);
		if(ours){
			const u32 congestion = t->congestion;
			had(t, t->nxt);
			t->congestion = congestion;
			opened(t);
			send_ack(t);
			news(t);
		}else{ // (they were connecting to us)
			t->state = syn_received;
			send(t, t->una, 0, SYN | ACK);
		}
	}
}

static void for_connection(struct tcp *t, const net_tcp *tcp, const u8 *data, size_t length){
	const u32 seq = ntohl(tcp->seq);
	const u32 room = BUFFER - t->in_length;
	if(t->state == syn_sent){
		new_answer(t, tcp);
		return;
	}
	// Is it in the window ?
	const u32 size = length + ((tcp->flags & SYN) != 0) + ((tcp->flags & FIN) != 0);
	const int start = after(seq, t->rcv), end = after(seq + size, t->rcv);
	if(start > (int)room || (size > 0 && end <= 0) || (size == 0 && start < 0)){
		if(!(tcp->flags & RST)){
			if((tcp->flags & SYN) && t->state == syn_received){
				send(t, t->una, 0, SYN | ACK); // (they didn't get it)
			}else{
				if((tcp->flags & ACK) && t->state >= established && t->state < time_wait
				   && after(ntohl(tcp->ack), t->una) > 0 && after(ntohl(tcp->ack), t->max_sent) <= 0){
					had(t, ntohl(tcp->ack)); // (what they say they've had is still true)
					output(t);
				}
				if(t->state != closed) send_ack(t);
			}
		}
		return;
	}
	if(tcp->flags & RST){
		if(start == 0 && t->their_finish && t->finish && t->out_length == 0){
			done(t); // (it was over anyway)
		}else if(start == 0){
			failed(t, (t->state == syn_received) ? tcp_refused : tcp_reset);
		}else{
			send_ack(t); // (if it's really from them, they'll send one that's right)
		}
		return;
	}
	if(tcp->flags & SYN){
		send_ack(t); // (the same)
		return;
	}
	if(!(tcp->flags & ACK)){
		return;
	}
	const bool opening = (t->state == syn_received);
	if(opening){
		if(ntohl(tcp->ack) != t->max_sent){
			send_reset(t->device, t->our_ip, t->their_ip, tcp, length);
			return;
		}
		const u32 congestion = t->congestion;
		had(t, t->max_sent);
		t->congestion = congestion;
		opened(t);
		t->window_seq = seq - 1; // (so this one says how much room there is)
	}
	if(!new_ack(t, tcp, length) || t->state == closed){
		return;
	}
	if(t->their_finish){ // (there can't be any more)
		output(t);
		if(size > 0) send_ack(t);
	}else if(size > 0){
		if(length > 0 && t->owner == NULL && t->listener == NULL){
			abandon(t); // (nobody's going to read it)
			return;
		}
		new_data(t, seq, data, length);
		if((tcp->flags & FIN) && seq + length == t->rcv){
			new_fin(t);
		}
		have_said = false;
		output(t);
		if(!have_said){ // (everything that we send does)
			send_ack(t);
		}
	}else{
		output(t);
	}
	if(opening && t->listener != NULL){
		news(t->listener);
	}
	news(t);
}

void new_tcp_packet(size_t id, u32 sip, u32 dip, void *data, size_t length){
	const net_tcp *tcp = data;
	const size_t header = (length < sizeof(net_tcp)) ? 0 : (tcp->header >> 4) * 4;
	if(header < sizeof(net_tcp) || header > length){
		return;
	}
	const pseudo_ip ip = { .sip = htonl(sip), .dip = htonl(dip), .proto = IP_TYPE_TCP, .length = htons(length) };
	const u32 sum = (u16)~onescomp(&ip, sizeof(ip)) + (u16)~onescomp(data, length);
	if((u16)(sum + (sum >> 16)) != 0xFFFF){
		printf("NET: a TCP packet is damaged\n");
		return;
	}
	if(sip == 0 || sip == IP_EVERYONE || !is_ours(dip)){
		return;
	}
	length -= header;
	struct tcp *t = find(dip, ntohs(tcp->dport), sip, ntohs(tcp->sport));
	if(t != NULL && t->state == time_wait && (tcp->flags & (SYN | RST | ACK)) == SYN && after(ntohl(tcp->seq), t->rcv) > 0){
		done(t); // (they want another one)
		t = NULL;
	}
	if(t != NULL){
		for_connection(t, tcp, (const u8 *)data + header, length);
		return;
	}
	struct tcp *listener = find_listener(ntohs(tcp->dport));
	if(listener != NULL && (tcp->flags & (SYN | RST | ACK)) == SYN){
		new_connection(listener, id, sip, dip, tcp);
	}else{
		send_reset(id, dip, sip, tcp, length);
	}
}

// There's a network on the way that this doesn't fit on, so send less at once
static void too_big(struct tcp *t, u32 mtu){
	const u32 least = 576 - sizeof(net_ip) - sizeof(net_tcp); // (which any has room for. Those can be split up too)
	const u32 headers = sizeof(net_ip) + sizeof(net_tcp);
	const u32 mss = (mtu < headers + least) ? least : mtu - headers;
	if(t->state < established || t->state >= time_wait || mss >= t->mss){
		return;
	}
	t->mss = mss;
	t->timing = false;
	t->recovering = false;
	t->same = 0;
	t->nxt = t->una; // (none of the big ones got there)
	t->resend = 0;
	output(t);
}

void tcp_not_delivered(u32 our_ip, u16 our_port, u32 their_ip, u16 their_port, u32 seq, u8 code, u32 mtu){
	struct tcp *t = find(our_ip, our_port, their_ip, their_port);
	if(t == NULL || after(seq, t->una) < 0 || after(seq, t->max_sent) >= 0){
		return; // (someone who can't see our packets would have to guess it)
	}
	if(code == ICMP_TOO_BIG){
		too_big(t, mtu);
	}else if(t->state == syn_sent){
		failed(t, (code == ICMP_NO_PORT || code == ICMP_NO_PROTOCOL) ? tcp_refused : tcp_unreachable);
	} // (once it's open, it could be mended before we give up)
}

// ---- time

// They haven't said that they've had what we sent
static void again(struct tcp *t){
	if(t->state == time_wait || t->state == fin_wait_2){
		done(t);
		return;
	}
	const bool opening = (t->state == syn_sent || t->state == syn_received);
	const bool asking = (!opening && t->window == 0); // (there's no room, but they're there. Or they were)
	if(++t->tries > (opening ? TRIES_OPEN : TRIES)){
		if(!opening) send(t, t->nxt, 0, RST | ACK);
		failed(t, tcp_lost);
		return;
	}
	t->timing = false;
	t->patience = (t->patience * 2 > RESEND_MAX) ? RESEND_MAX : t->patience * 2;
	start_timer(t);
	if(opening){
		send(t, t->una, 0, (t->state == syn_sent) ? SYN : SYN | ACK);
	}else if(asking && t->out_length > 0){
		send(t, t->una, 1, ACK);
		if(t->nxt == t->una) t->nxt++;
		if(after(t->nxt, t->max_sent) > 0) t->max_sent = t->nxt;
	}else{
		// Everything could have been, so start again
		lost_some(t);
		t->congestion = t->mss;
		t->recovering = false;
		t->same = 0;
		t->nxt = t->una;
		if(t->window == 0){
			resend_first(t); // (it's only the FIN, which needs no room)
			t->nxt = t->max_sent;
		}else{
			output(t);
		}
	}
}

void tcp_check(void){
	const u64 time = now();
	for(struct tcp *t = all; t != NULL; t = t->next){
		if(t->resend != 0 && time >= t->resend){
			t->resend = 0;
			again(t);
		}
	}
	for(struct tcp **p = &all; *p != NULL;){
		struct tcp *t = *p;
		if(t->state == closed && t->owner == NULL){
			*p = t->next;
			free_buffers(t);
			free(t);
		}else{
			p = &t->next;
		}
	}
}
