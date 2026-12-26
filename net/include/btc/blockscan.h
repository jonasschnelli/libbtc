/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup net_api
//! Downloads many blocks from several nodes at the same time, for example to search them for the transactions of a wallet.
//!
//! The list of blocks comes from the headers, which the SPV client downloads first:
//!
//! @code{.c}
//! btc_spv_client* client = btc_spv_client_new(chain, false, false);
//! client->headers_only = true;
//! ... load, discover peers and run it ...
//! btc_chain_entry* blocks = client->headers_db->get_chain(client->headers_db_ctx, height, &count);
//!
//! btc_block_scanner* scanner = btc_block_scanner_new(chain, false);
//! btc_node_group_add_peers_by_ip_or_seed(btc_block_scanner_get_nodegroup(scanner), NULL);
//! btc_block_scanner_set_blocks(scanner, blocks, count, on_block, ctx);
//! if (btc_block_scanner_run(scanner) == BTC_SCAN_OK)
//!     ... on_block was called for each of them ...
//! btc_block_scanner_free(scanner);
//! @endcode
//!
//! The hashes decide what is correct, so they have to come from headers with a checked proof of work.

#ifndef __LIBBTC_BLOCKSCAN_H__
#define __LIBBTC_BLOCKSCAN_H__

#include <btc/btc.h>
#include <btc/chainparams.h>
#include <btc/headersdb.h>
#include <btc/net.h>
#include <btc/netblock.h>

LIBBTC_BEGIN_DECL

//! The result of btc_block_scanner_run().
enum btc_scan_result {
    BTC_SCAN_OK,        //!< all blocks are done
    BTC_SCAN_STOPPED,   //!< the callback has returned false
    BTC_SCAN_NOT_FOUND, //!< the nodes answer, but they don't have the next block
    BTC_SCAN_NO_NODES,  //!< there is no node left, or none could be reached
};

//! Called for each block in the order of the list. The transactions and witnesses were compared with the hash.
//!
//! @param position the one in the list
//! @param block only valid during the call
//! @return false to stop
typedef bool (*btc_block_scanner_cb)(void* ctx, size_t position, const btc_block* block);

//! The download of many blocks. Its content isn't public.
typedef struct btc_block_scanner_ btc_block_scanner;

//! Create a scanner, to be freed with btc_block_scanner_free().
//!
//! @param debug prints the log to stdout
//! @return `NULL` if libevent can't be initialized
LIBBTC_API btc_block_scanner* btc_block_scanner_new(const btc_chainparams* chain, bool debug);
//! End all connections and free the scanner, but not the list of blocks. `NULL` is allowed.
LIBBTC_API void btc_block_scanner_free(btc_block_scanner* scanner);

//! Get the nodes to use. Its callbacks belong to the scanner, except for the log.
LIBBTC_API btc_node_group* btc_block_scanner_get_nodegroup(btc_block_scanner* scanner);

//! Set the list of blocks.
//!
//! @param blocks isn't copied, so it has to stay valid until the scanner is freed
//! @param ctx for the callback
LIBBTC_API void btc_block_scanner_set_blocks(btc_block_scanner* scanner, const btc_chain_entry* blocks, size_t count, btc_block_scanner_cb callback, void* ctx);

//! Connect to the nodes and return when all blocks are done, or when that isn't possible. Has to be called once.
//!
//! Blocks that come before their turn stay in memory, but never more than 16.
LIBBTC_API enum btc_scan_result btc_block_scanner_run(btc_block_scanner* scanner);

//! Get what btc_block_scanner_run() has returned. Before the end, it is BTC_SCAN_NO_NODES.
LIBBTC_API enum btc_scan_result btc_block_scanner_get_result(const btc_block_scanner* scanner);

LIBBTC_END_DECL

#endif // __LIBBTC_BLOCKSCAN_H__
