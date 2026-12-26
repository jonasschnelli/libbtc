/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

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
//! The messages of the P2P protocol: create them, write them and read them. It doesn't need a connection.

#ifndef __LIBBTC_PROTOCOL_H__
#define __LIBBTC_PROTOCOL_H__

#include <btc/btc.h>
#include <btc/buffer.h>
#include <btc/cstr.h>
#include <btc/vector.h>

/* before LIBBTC_BEGIN_DECL: headers of the system don't belong into extern "C" */
#ifdef _WIN32
#ifndef _MSC_VER
#include <getopt.h>
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

LIBBTC_BEGIN_DECL

//! The largest payload of a message, the same as in Bitcoin Core (`MAX_PROTOCOL_MESSAGE_LENGTH`)
#define BTC_MAX_P2P_MSG_SIZE 4000000U

//! The size of the header of a message: magic (4 bytes), command (12), length (4) and checksum (4)
#define BTC_P2P_HDRSZ 24U

//! What a node offers to others.
enum service_bits {
    BTC_NODE_NETWORK = (1 << 0),         //!< it has all blocks
    BTC_NODE_COMPACT_FILTERS = (1 << 6), //!< it has block filters (BIP157)
};

//! @name Commands
//! The names of the messages, for btc_p2p_message_new() and #btc_p2p_msg_hdr
//! @{
#define BTC_MSG_VERSION "version"       //!< the first message in both directions
#define BTC_MSG_VERACK "verack"         //!< confirms the version
#define BTC_MSG_PING "ping"             //!< the peer has to answer it with a pong
#define BTC_MSG_PONG "pong"             //!< the answer to a ping, with the same content
#define BTC_MSG_GETDATA "getdata"       //!< asks for blocks or transactions
#define BTC_MSG_GETHEADERS "getheaders" //!< asks for headers
#define BTC_MSG_HEADERS "headers"       //!< contains headers
#define BTC_MSG_GETBLOCKS "getblocks"   //!< asks for the hashes of blocks
#define BTC_MSG_BLOCK "block"           //!< contains a block
#define BTC_MSG_INV "inv"               //!< announces blocks or transactions
#define BTC_MSG_TX "tx"                 //!< contains a transaction

#define BTC_MSG_GETCFILTERS "getcfilters" //!< asks for block filters (BIP157)
#define BTC_MSG_CFILTER "cfilter"         //!< contains a block filter

#define BTC_MSG_GETCFHEADERS "getcfheaders" //!< asks for the headers of block filters
#define BTC_MSG_CFHEADERS "cfheaders"       //!< contains headers of block filters

#define BTC_MSG_GETCFCHECKPT "getcfcheckpt" //!< asks for some of the headers of block filters
#define BTC_MSG_CFCHECKPT "cfcheckpt"       //!< contains some of the headers of block filters
//! @}

//! What a #btc_p2p_inv_msg stands for. enum #GetDataMsg also has the types with a witness.
enum BTC_INV_TYPE {
    BTC_INV_TYPE_ERROR = 0,          //!< nothing, peers ignore it
    BTC_INV_TYPE_TX = 1,             //!< a transaction
    BTC_INV_TYPE_BLOCK = 2,          //!< a block
    BTC_INV_TYPE_FILTERED_BLOCK = 3, //!< a block with a bloom filter (BIP37)
    BTC_INV_TYPE_CMPCT_BLOCK = 4,    //!< a compact block (BIP152)
};

//! The most headers in a "headers" message
#define MAX_HEADERS_RESULTS 2000U
//! The most entries in an "inv" message
#define BTC_MAX_INV_SIZE 50000U

//! The version of the protocol that we send to peers
#define BTC_PROTOCOL_VERSION 70014

//! The longest command, without a terminating NUL
#define BTC_P2P_COMMAND_SIZE 12

//! The header of a message.
typedef struct btc_p2p_msg_hdr_ {
    unsigned char netmagic[4];              //!< the network, see #btc_chainparams
    char command[BTC_P2P_COMMAND_SIZE + 1]; //!< one byte more than in the message, always NUL terminated
    uint32_t data_len;                      //!< the size of the payload
    unsigned char hash[4];                  //!< the checksum: the first bytes of the double SHA256 of the payload
} btc_p2p_msg_hdr;

//! An entry of an "inv" or "getdata" message.
typedef struct btc_p2p_inv_msg_ {
    uint32_t type; //!< see enum #GetDataMsg
    uint256 hash;  //!< of the block or the transaction
} btc_p2p_inv_msg;

//! The address of a node.
typedef struct btc_p2p_address_ {
    uint32_t time;        //!< when it was seen the last time. Not used in a "version" message
    uint64_t services;    //!< flags of enum #service_bits
    unsigned char ip[16]; //!< an IPv6 address. An IPv4 address has 10 zeros and 2 bytes 0xff in front
    uint16_t port;        //!< in the byte order of this computer
} btc_p2p_address;

//! The payload of a "version" message.
typedef struct btc_p2p_version_msg_ {
    int32_t version;           //!< of the protocol
    uint64_t services;         //!< flags of enum #service_bits
    int64_t timestamp;         //!< seconds since 1970
    btc_p2p_address addr_recv; //!< the address of the receiver
    btc_p2p_address addr_from; //!< the address of the sender
    uint64_t nonce;            //!< a random number
    char useragent[128];       //!< the name of the software. A longer one is cut
    int32_t start_height;      //!< the last block that the sender has
    uint8_t relay;             //!< 1 if the sender wants to get transactions (BIP37)
} btc_p2p_version_msg;

//! The types of a "getdata" or "inv" message. These numbers are defined by the protocol.
enum GetDataMsg {
    MSG_TX = 1,    //!< a transaction
    MSG_BLOCK = 2, //!< a block
    // ORed into other flags to add witness
    MSG_WITNESS_FLAG = 1 << 30, //!< added to another type, it means: with the witnesses
    // The following can only occur in getdata. Invs always use TX or BLOCK.
    MSG_FILTERED_BLOCK = 3,  //!< Defined in BIP37
    MSG_CMPCT_BLOCK = 4,     //!< Defined in BIP152
    MSG_WITNESS_BLOCK = MSG_BLOCK | MSG_WITNESS_FLAG, //!< Defined in BIP144
    MSG_WITNESS_TX = MSG_TX | MSG_WITNESS_FLAG,       //!< Defined in BIP144
    MSG_FILTERED_WITNESS_BLOCK = MSG_FILTERED_BLOCK | MSG_WITNESS_FLAG, //!< a filtered block with the witnesses
};

/* =================================== */
/* VERSION MESSAGE */
/* =================================== */

//! Fill the payload of a "version" message, with the current time and a random nonce.
//!
//! @param addrFrom may be `NULL`
//! @param addrTo may be `NULL`
//! @param strSubVer the name of the software. It is left out if it has more than 127 characters. May be `NULL`
//! @param relay false if the peer shouldn't send transactions
LIBBTC_API void btc_p2p_msg_version_init(btc_p2p_version_msg* msg, const btc_p2p_address* addrFrom, const btc_p2p_address* addrTo, const char* strSubVer, bool relay);

//! Append the payload of a "version" message to a string.
LIBBTC_API void btc_p2p_msg_version_ser(const btc_p2p_version_msg* msg, cstring* buf);

//! Read the payload of a "version" message.
//!
//! relay is true if the message ends in front of it, which BIP37 allows.
//!
//! @return false if it isn't valid
LIBBTC_API bool btc_p2p_msg_version_deser(btc_p2p_version_msg* msg, struct const_buffer* buf);

/* =================================== */
/* INV MESSAGE */
/* =================================== */

//! Fill an entry of an "inv" or "getdata" message.
//!
//! @param type see enum #GetDataMsg
LIBBTC_API void btc_p2p_msg_inv_init(btc_p2p_inv_msg* msg, uint32_t type, const uint256 hash);

//! Append an entry of an "inv" or "getdata" message to a string. The number of entries has to be in front of the first one.
LIBBTC_API void btc_p2p_msg_inv_ser(const btc_p2p_inv_msg* msg, cstring* buf);

//! Read an entry of an "inv" or "getdata" message.
//!
//! @return false if there aren't enough bytes
LIBBTC_API bool btc_p2p_msg_inv_deser(btc_p2p_inv_msg* msg, struct const_buffer* buf);

/* =================================== */
/* ADDR MESSAGE */
/* =================================== */

//! Set an address to zeros.
LIBBTC_API void btc_p2p_address_init(btc_p2p_address* addr);

//! Copy the IP and the port of a `sockaddr` (IPv4 or IPv6). All other types are ignored.
LIBBTC_API void btc_addr_to_p2paddr(const struct sockaddr* addr, btc_p2p_address* addr_out);

//! Read an address.
//!
//! @param protocol_version the address has no time before 31402. Use 0 for a "version" message
//! @return false if there aren't enough bytes
LIBBTC_API bool btc_p2p_deser_addr(unsigned int protocol_version, btc_p2p_address* addr, struct const_buffer* buf);

//! Append an address to a string.
//!
//! @param protover the address has no time before 31402. Use 0 for a "version" message
LIBBTC_API void btc_p2p_ser_addr(unsigned int protover, const btc_p2p_address* addr, cstring* str_out);

//! Copy an address to a `sockaddr`.
//!
//! @param addr_out must have room for a `sockaddr_in6` (use `sockaddr_storage`)
LIBBTC_API void btc_p2paddr_to_addr(const btc_p2p_address* p2p_addr, struct sockaddr* addr_out);

/* =================================== */
/* P2P MSG-HDR */
/* =================================== */

//! Read the header of a message.
//!
//! It accepts every content, use btc_p2p_msghdr_is_valid() for the data of a peer.
//!
//! @param hdr zeroed if there are fewer than BTC_P2P_HDRSZ bytes
LIBBTC_API void btc_p2p_deser_msghdr(btc_p2p_msg_hdr* hdr, struct const_buffer* buf);

//! Can this header be the start of a message?
//!
//! @return false if it belongs to a different network, if the command contains something else than printable ASCII padded
//!   with zeros, or if the payload is too large
LIBBTC_API bool btc_p2p_msghdr_is_valid(const btc_p2p_msg_hdr* hdr, const unsigned char netmagic[4]);

//! Compare the checksum in the header with the payload.
//!
//! @param payload must have hdr->data_len bytes
LIBBTC_API bool btc_p2p_msg_checksum_ok(const btc_p2p_msg_hdr* hdr, const void* payload);

//! Create a complete message with its header, to be freed with cstr_free().
//!
//! @param netmagic see #btc_chainparams
//! @param data the payload, can be `NULL` if data_len is 0
//! @return `NULL` if the command has more than 12 characters
LIBBTC_API cstring* btc_p2p_message_new(const unsigned char netmagic[4], const char* command, const void* data, uint32_t data_len);

/* =================================== */
/* GETHEADER MESSAGE */
/* =================================== */

//! Append the payload of a "getheaders" message to a string.
//!
//! @param blocklocators the hashes of known blocks (#uint256), the newest one first
//! @param hashstop the last header we want, or `NULL` for as many as possible
LIBBTC_API void btc_p2p_msg_getheaders(const vector* blocklocators, const uint256 hashstop, cstring* str_out);

//! Read the payload of a "getheaders" message.
//!
//! @param blocklocators gets up to 101 hashes. Create it with `vector_new(8, btc_free)`
//! @return false if it isn't valid. blocklocators can contain some hashes then
LIBBTC_API bool btc_p2p_deser_msg_getheaders(vector* blocklocators, uint256 hashstop, struct const_buffer* buf);

LIBBTC_END_DECL

#endif // __LIBBTC_PROTOCOL_H__
