/*

 The MIT License (MIT)

 Copyright (c) 2016 Jonas Schnelli

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

 */

//! @file
//! @ingroup net_api
//! Connections to nodes of the Bitcoin network. For complete tasks, see netspv.h, netblock.h and blockscan.h.
//!
//! Everything happens in the thread that runs btc_node_group_event_loop(), there are no locks.
//!
//! Callbacks may disconnect nodes, and may stop the loop. But they must not free a node or the group, because the caller
//! still works with them.

#ifndef __LIBBTC_NET_H__
#define __LIBBTC_NET_H__

#include <btc/btc.h>
#include <btc/buffer.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/protocol.h>
#include <btc/vector.h>

LIBBTC_BEGIN_DECL

/* lets the compiler check the arguments of the log functions */
#if defined(__GNUC__) && !defined(_WIN32)
#define LIBBTC_PRINTF_FORMAT(format_pos, args_pos) __attribute__((format(printf, format_pos, args_pos)))
#else
#define LIBBTC_PRINTF_FORMAT(format_pos, args_pos) /* empty */
#endif

//! The size of the buffer for received data while a node is idle, in bytes
#define BTC_P2P_MESSAGE_CHUNK_SIZE 4096U

//! What happens with a node. A node can have several of these flags.
enum NODE_STATE {
    NODE_CONNECTING = (1 << 0),                    //!< there is no answer yet
    NODE_CONNECTED = (1 << 1),                     //!< connected, but maybe still without the handshake
    NODE_ERRORED = (1 << 2),                       //!< it had a problem, and isn't used again
    NODE_TIMEOUT = (1 << 3),                       //!< the reason: it didn't answer in time
    NODE_HEADERSYNC = (1 << 4),                    //!< the SPV client has asked it for headers
    NODE_BLOCKSYNC = (1 << 5),                     //!< the SPV client has asked it for blocks
    NODE_MISBEHAVED = (1 << 6),                    //!< it has violated the protocol, and isn't used again
    NODE_DISCONNECTED = (1 << 7),                  //!< the connection has ended
    NODE_DISCONNECTED_FROM_REMOTE_PEER = (1 << 8), //!< the reason: the peer has ended the connection
};

struct btc_node_;
//! A group of nodes that share one event loop.
//!
//! All callbacks can be `NULL`, except for the log.
typedef struct btc_node_group_ {
    void* ctx;                     //!< for the application, useful together with the callbacks
    struct event_base* event_base; //!< the loop of libevent
    vector* nodes;                 //!< the nodes of the group (btc_node*), which owns them
    char clientstr[1024];          //!< the name that the peers get, `libbtc` and the version by default
    //! The number of connections, 3 by default.
    //!
    //! More are started, because many nodes can't be reached. The surplus is closed, without a callback, as soon as this
    //! number of nodes has completed the handshake. These nodes can be used again later.
    int desired_amount_connected_nodes;
    const btc_chainparams* chainparams; //!< the network

    //! The log function, does nothing by default. The text contains data of the peers, but no control characters
    int (*log_write_cb)(const char* format, ...) LIBBTC_PRINTF_FORMAT(1, 2);
    //! Called for every message with a valid header and checksum, also before the handshake. buf is the payload.
    //! Return false to skip the internal logic (version, verack and ping)
    bool (*parse_cmd_cb)(struct btc_node_* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf);
    //! Called after the internal logic, if the node is still connected. buf is the payload.
    //! Before the end of the handshake, only "version" and "verack" get here
    void (*postcmd_cb)(struct btc_node_* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf);
    //! Called if a node was connected, or if its connection ends for another reason than btc_node_disconnect()
    void (*node_connection_state_changed_cb)(struct btc_node_* node);
    //! Called after the connection to a node has ended. Return false to not connect to another one
    bool (*should_connect_to_more_nodes_cb)(struct btc_node_* node);
    //! Called once per node, from now on it accepts all messages
    void (*handshake_done_cb)(struct btc_node_* node);
    //! Called every few seconds for each node. Return false to skip the internal logic (timeouts and pings)
    bool (*periodic_timer_cb)(struct btc_node_* node, uint64_t* time);
} btc_node_group;

//! A peer, and the connection to it.
typedef struct btc_node_ {
    struct sockaddr_storage addr;  //!< IPv4 or IPv6
    struct bufferevent* event_bev; //!< the connection in libevent, `NULL` if there is none
    struct event* timer_event;     //!< the timer in libevent, `NULL` without a connection
    btc_node_group* nodegroup;     //!< the group it belongs to
    int nodeid;                    //!< its number in the group, starts with 1
    uint64_t lastping;             //!< the time of our last ping
    uint64_t time_started_con;     //!< when we have started to connect
    uint64_t time_read_paused;     //!< since when we don't read, because the peer doesn't read our answers. 0: we do

    cstring* recvBuffer;    //!< the start of a message that isn't complete yet
    bool receiving;         //!< btc_node_receive() is working with recvBuffer
    uint64_t services;      //!< flags of the peer, see enum #service_bits
    uint32_t state;         //!< flags of enum #NODE_STATE
    bool version_received;  //!< the peer has sent its version
    bool version_handshake; //!< the handshake is complete

    unsigned int bestknownheight; //!< the height of the last block that the peer claims to have
    uint256 announced_block;      //!< the last new block it has announced to the SPV client, or zero

    uint32_t hints; //!< for the application
} btc_node;

//! A log function that prints to stdout, for log_write_cb of a group.
LIBBTC_API int net_write_log_printf(const char* format, ...) LIBBTC_PRINTF_FORMAT(1, 2);

/* =================================== */
/* NODES */
/* =================================== */

//! Create a node without an address. After btc_node_group_add_node(), it belongs to the group.
LIBBTC_API btc_node* btc_node_new(void);
//! Disconnect and free a node that doesn't belong to a group. `NULL` is allowed.
LIBBTC_API void btc_node_free(btc_node* node);

//! Set the address of a node, `1.2.3.4:8333` or `[2001:db8::1]:8333`.
//!
//! @return false if it can't be parsed, host names aren't resolved. Without a port, it is 0
LIBBTC_API bool btc_node_set_ipport(btc_node* node, const char* ipport);

//! Room for `[IPv6 address]:port` and a NUL
#define BTC_IPPORT_MAX_SIZE 64

//! Write the address of a node in the format of btc_node_set_ipport().
//!
//! @param size the size of ipport_out, BTC_IPPORT_MAX_SIZE is always enough
//! @return false (and an empty string) if the node has no address, and also if it doesn't fit
LIBBTC_API bool btc_node_get_ipport(const btc_node* node, char* ipport_out, size_t size);

//! Disconnect a node, it isn't used again. Doesn't call a callback and doesn't connect to another node.
LIBBTC_API void btc_node_disconnect(btc_node* node);

//! Disconnect a node that has violated the protocol, and connect to another one if necessary.
//!
//! @return always false
LIBBTC_API bool btc_node_misbehave(btc_node* node);

//! Process bytes that were received from the peer, in pieces of any size.
//!
//! Calls the callbacks of the group for every complete message. Only a message that isn't complete yet is stored.
//!
//! @return false if the node isn't connected (any more), for example because the data was invalid
LIBBTC_API bool btc_node_receive(btc_node* node, const void* data, size_t len);

/* =================================== */
/* NODE GROUPS */
/* =================================== */

//! Create a group without nodes, to be freed with btc_node_group_free().
//!
//! @param chainparams `NULL` is the main network
//! @return `NULL` if libevent can't be initialized
LIBBTC_API btc_node_group* btc_node_group_new(const btc_chainparams* chainparams);
//! Disconnect and free all nodes, and free the group. `NULL` is allowed. Must not be called from a callback.
LIBBTC_API void btc_node_group_free(btc_node_group* group);

//! Disconnect all nodes. This also ends the event loop.
LIBBTC_API void btc_node_group_shutdown(btc_node_group* group);

//! Add a node to a group, which owns it from now on.
LIBBTC_API void btc_node_group_add_node(btc_node_group* group, btc_node* node);

//! Run the event loop. Returns when no connection is left.
//!
//! Call btc_node_group_connect_next_nodes() before.
LIBBTC_API void btc_node_group_event_loop(btc_node_group* group);

//! Connect to more nodes, if there are less than desired_amount_connected_nodes.
//!
//! Nodes of different networks (the first 16 bits of an IPv4 address, 32 bits for IPv6) are used first.
//!
//! @return false if that isn't possible, because all known nodes have been used
LIBBTC_API bool btc_node_group_connect_next_nodes(btc_node_group* group);

//! Get the number of nodes with a state, for example NODE_CONNECTED.
LIBBTC_API int btc_node_group_amount_of_connected_nodes(btc_node_group* group, enum NODE_STATE state);

//! Send our version, the first message of the handshake. btc_node_connection_state_changed() already does it.
LIBBTC_API void btc_node_send_version(btc_node* node);

//! Send a message of btc_p2p_message_new() to a node. data still belongs to the caller.
//!
//! @return false if data is `NULL` or the node isn't connected
LIBBTC_API bool btc_node_send(btc_node* node, const cstring* data);

//! Handle one message. btc_node_receive() calls it with checked messages.
//!
//! @param buf exactly its payload
//! @return false if the node isn't connected any more
LIBBTC_API bool btc_node_parse_message(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf);

//! Has to be called after state of a node was changed.
//!
//! It calls the callback, sends our version to a connected node, and replaces one with NODE_ERRORED or NODE_MISBEHAVED.
LIBBTC_API void btc_node_connection_state_changed(btc_node* node);

/* =================================== */
/* DNS */
/* =================================== */

//! Add nodes to a group, either from a list of addresses, or from the DNS seeds of the network.
//!
//! The DNS seeds are asked with blocking calls, which can take a few seconds.
//!
//! @param ips addresses with commas or spaces in between: `1.2.3.4:8333, [2001:db8::1]:8333`. Without a port, it is the
//!   default one of the network. Invalid and repeated addresses are skipped. `NULL` asks the DNS seeds
//! @return false if no node was added
LIBBTC_API bool btc_node_group_add_peers_by_ip_or_seed(btc_node_group* group, const char* ips);

//! Get addresses from a DNS seed.
//!
//! @param ips_out gets strings like `1.2.3.4:8333`. Create it with `vector_new(8, btc_free)`
//! @param family `AF_INET`, `AF_INET6` or `AF_UNSPEC` (what this computer can use)
//! @return the number of added addresses, 0 after an error
LIBBTC_API int btc_get_peers_from_dns(const char* seed, vector* ips_out, int port, int family);

LIBBTC_END_DECL

#endif // __LIBBTC_NET_H__
