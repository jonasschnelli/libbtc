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
//! A client that downloads the chain from full nodes: the headers of old blocks, and complete blocks as soon as they could
//! contain something of interest.
//!
//! All headers are checked (proof of work, difficulty, time), and so are the transactions of a block (against the merkle
//! root in its header). The client can't check if a transaction is valid. It relies on the proof of work for this, so
//! payments need confirmations. It also can't know if all its peers hide newer blocks.

#ifndef __LIBBTC_NETSPV_H__
#define __LIBBTC_NETSPV_H__

#include <btc/blockchain.h>
#include <btc/btc.h>
#include <btc/headersdb.h>
#include <btc/net.h>
#include <btc/tx.h>
#include <btc/vector.h>

LIBBTC_BEGIN_DECL

//! What the client downloads.
enum SPV_CLIENT_STATE {
    SPV_HEADER_SYNC_FLAG = (1 << 0),    //!< download headers, this is how it starts
    SPV_FULLBLOCK_SYNC_FLAG = (1 << 1), //!< download blocks, stays like this
};

//! The SPV client. Set the options and the callbacks before btc_spv_client_runloop().
//!
//! All callbacks can be `NULL`. They may disconnect nodes, but not free anything.
typedef struct btc_spv_client_ {
    btc_node_group* nodegroup;          //!< the nodes. Its callbacks belong to the client, except for the log
    uint64_t oldest_item_of_interest;   //!< option: oldest key birthday (or similar), 5 minutes ago by default
    bool headers_only;                  //!< option: never download blocks, only all headers. See blockscan.h for the blocks
    bool use_checkpoints;               //!< option: if false, the chain of headers starts with the genesis block
    const btc_chainparams* chainparams; //!< the network
    int stateflags;                     //!< one of enum #SPV_CLIENT_STATE
    uint64_t last_statecheck_time;      //!< internal: the last time it has looked for something to do
    bool called_sync_completed;         //!< internal: sync_completed isn't called again

    void* headers_db_ctx;                       //!< the database of the headers
    const btc_headers_db_interface* headers_db; //!< the functions for headers_db_ctx

    //! Internal: the node that has to answer, `NULL` if there is nothing to do. Data is requested from one node at a time,
    //! everything that wasn't requested is ignored
    btc_node* sync_node;
    uint64_t last_request_time; //!< internal: the time of the request, or when a part of the answer has arrived
    vector* requested_blocks;   //!< internal: hashes of blocks that haven't arrived yet
    bool requested_by_locator;  //!< internal: these blocks follow a known one, and weren't announced as new

    //! Called when a header was connected, with or without its block. It can be part of a fork
    void (*header_connected)(struct btc_spv_client_* client);

    //! Called when no connected node has more blocks than we do. Will be called only once, new blocks arrive after that
    void (*sync_completed)(struct btc_spv_client_* client);

    //! Called when a message with headers has been processed. Return false to not continue with loading headers or blocks
    bool (*header_message_processed)(struct btc_spv_client_* client, btc_node* node, btc_blockindex* newtip);

    //! Called for each downloaded block, before the ones for its transactions. size is in bytes
    void (*block_connected)(struct btc_spv_client_* client, btc_node* node, btc_blockindex* blockindex, uint32_t tx_count, size_t size);

    //! Called for each transaction of a downloaded block. tx is only valid during the call.
    //!
    //! After a reorganization, this contains blocks that aren't part of the best chain any more
    void (*sync_transaction)(void* ctx, btc_tx* tx, unsigned int pos, btc_blockindex* blockindex);
    void* sync_transaction_ctx; //!< the ctx for sync_transaction
} btc_spv_client;

//! Create a client, to be freed with btc_spv_client_free().
//!
//! @param params the network, `NULL` is the main network
//! @param debug prints the log to stdout
//! @param headers_memonly doesn't store the headers in a file
//! @return `NULL` if libevent can't be initialized
LIBBTC_API btc_spv_client* btc_spv_client_new(const btc_chainparams* params, bool debug, bool headers_memonly);
//! End all connections and free the client. `NULL` is allowed. Must not be called from a callback.
LIBBTC_API void btc_spv_client_free(btc_spv_client* client);

//! Load the headers from a file, which is created if it doesn't exist.
//!
//! @param file_path `NULL` is headers.db in the directory of Bitcoin Core
//! @return false if the file can't be used. last_error of headers_db tells why
LIBBTC_API bool btc_spv_client_load(btc_spv_client* client, const char* file_path);

//! Set the nodes to use.
//!
//! @param ips see btc_node_group_add_peers_by_ip_or_seed(), `NULL` asks the DNS seeds
//! @return false if there are none
LIBBTC_API bool btc_spv_client_discover_peers(btc_spv_client* client, const char* ips);

//! Connect to the nodes, and download headers and blocks.
//!
//! It returns when all connections have ended and no other node is left. btc_node_group_shutdown() ends it earlier.
LIBBTC_API void btc_spv_client_runloop(btc_spv_client* client);

//! Request headers or blocks from a node, if one of them has something new. Is called automatically.
//!
//! @return true if there is something to download, also if this was already in progress
LIBBTC_API bool btc_net_spv_request_headers(btc_spv_client* client);

LIBBTC_END_DECL

#endif // __LIBBTC_NETSPV_H__
