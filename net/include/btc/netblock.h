/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup net_api
//! Complete blocks, and the download of a single one, without the rest of the chain. Independent of the SPV client.
//!
//! @code{.c}
//! btc_block_fetcher* fetcher = btc_block_fetcher_new(chain, false);
//! btc_node_group_add_peers_by_ip_or_seed(fetcher->nodegroup, NULL);
//! btc_block_fetcher_set_hash(fetcher, hash);
//! if (btc_block_fetcher_run(fetcher) == BTC_FETCH_OK)
//!     ... fetcher->block ...
//! btc_block_fetcher_free(fetcher);
//! @endcode
//!
//! One node is asked at a time. If it doesn't answer, or if its answer is wrong, it is the turn of the next one.
//!
//! The hash decides what is correct, so it has to come from a source you trust. Instead of the hash, the height is enough
//! between two checkpoints: the headers from one to the other prove which block is the right one.

#ifndef __LIBBTC_NETBLOCK_H__
#define __LIBBTC_NETBLOCK_H__

#include <btc/block.h>
#include <btc/btc.h>
#include <btc/chainparams.h>
#include <btc/checkpoints.h>
#include <btc/net.h>
#include <btc/vector.h>

LIBBTC_BEGIN_DECL

/* =================================== */
/* BLOCKS */
/* =================================== */

//! A block with all its transactions.
typedef struct btc_block_ {
    btc_block_header header; //!< its first 80 bytes
    uint256 hash;            //!< of the header
    vector* txs;             //!< btc_tx*, the first one is the coinbase
    size_t size;             //!< in bytes, including the witnesses
} btc_block;

//! Read a serialized block, and check that its transactions and witnesses belong to the header.
//!
//! The proof of work isn't checked: compare the hash with the one you expect. A block from before the activation of SegWit
//! doesn't need its witnesses.
//!
//! @return the block, to be freed with btc_block_free(), or `NULL` if it is invalid
LIBBTC_API btc_block* btc_block_deserialize(const uint8_t* data, size_t len);
//! Free a block and its transactions. `NULL` is allowed.
LIBBTC_API void btc_block_free(btc_block* block);

//! Get the height that the coinbase transaction contains (BIP34).
//!
//! @return false if there is none. All blocks have it since 2013, in older ones it can be wrong
LIBBTC_API bool btc_block_get_height(const btc_block* block, uint32_t* height_out);

/* =================================== */
/* DOWNLOAD OF A SINGLE BLOCK */
/* =================================== */

//! The result of btc_block_fetcher_run().
enum btc_fetch_result {
    BTC_FETCH_OK,        //!< the block is there
    BTC_FETCH_NOT_FOUND, //!< the nodes answer, but they don't have it
    BTC_FETCH_NO_NODES,  //!< no node has given a useful answer
};

//! The download of a single block. Only nodegroup and block are for the application.
typedef struct btc_block_fetcher_ {
    btc_node_group* nodegroup; //!< the nodes to use. Its callbacks belong to the fetcher, except for the log
    btc_block* block;          //!< the result, `NULL` until it is complete. Belongs to the fetcher

    uint256 hash;                //!< the block we want. With checkpoints, it is only known after the headers
    uint32_t height;             //!< the height of the block we want, only with checkpoints
    const btc_checkpoint* start; //!< the checkpoint before it. `NULL` as soon as the hash is known
    const btc_checkpoint* end;   //!< the checkpoint after it

    uint256 last_hash;    //!< the hash of the last header after start
    uint32_t last_height; //!< the height of the last header after start

    btc_node* node;        //!< the node that has to answer, `NULL` if there is none
    uint64_t request_time; //!< when it was asked
    uint8_t ping_nonce[8]; //!< the content of the ping that follows a request
    int not_found;         //!< the number of nodes that don't have it
} btc_block_fetcher;

//! Create a fetcher, to be freed with btc_block_fetcher_free().
//!
//! @param debug prints the log to stdout
//! @return `NULL` if libevent can't be initialized
LIBBTC_API btc_block_fetcher* btc_block_fetcher_new(const btc_chainparams* chain, bool debug);
//! End all connections, and free the fetcher and its block. `NULL` is allowed.
LIBBTC_API void btc_block_fetcher_free(btc_block_fetcher* fetcher);

//! Download the block with this hash.
LIBBTC_API void btc_block_fetcher_set_hash(btc_block_fetcher* fetcher, const uint256 hash);

//! Download the block at a height between two checkpoints. They have to stay valid.
//!
//! @return false if it isn't between them
//! @see btc_find_checkpoints()
LIBBTC_API bool btc_block_fetcher_set_height(btc_block_fetcher* fetcher, const btc_checkpoint* start, const btc_checkpoint* end, uint32_t height);

//! Find the checkpoints of the main chain around a height.
//!
//! @return false if there is none after it, and for all other chains
LIBBTC_API bool btc_find_checkpoints(const btc_chainparams* chain, uint32_t height, const btc_checkpoint** start_out, const btc_checkpoint** end_out);

//! Connect to the nodes in the group, and return when the block is there or when it can't be found.
//!
//! Has to be called once, after btc_block_fetcher_set_hash() or btc_block_fetcher_set_height().
LIBBTC_API enum btc_fetch_result btc_block_fetcher_run(btc_block_fetcher* fetcher);

LIBBTC_END_DECL

#endif // __LIBBTC_NETBLOCK_H__
