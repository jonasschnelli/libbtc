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
//! The interface of a database for block headers. libbtc has one, #btc_headers_db_interface_file.
//!
//! The database checks the proof of work and the difficulty of every header. The tip is the end of the chain with the most
//! work.
//!
//! A #btc_blockindex belongs to the database. It is valid until the next header is connected, and only the last headers
//! stay in memory: prev is `NULL` at the end of them.

#ifndef __LIBBTC_HEADERSDB_H__
#define __LIBBTC_HEADERSDB_H__

#include <btc/blockchain.h>
#include <btc/btc.h>
#include <btc/chainparams.h>
#include <btc/checkpoints.h>
#include <btc/vector.h>

LIBBTC_BEGIN_DECL

//! What happened to a header.
enum btc_headers_db_result {
    BTC_HEADER_CONNECTED, //!< it is new. Or it was already known, and is the tip again after disconnect_tip
    BTC_HEADER_KNOWN,     //!< nothing has changed
    BTC_HEADER_NO_PARENT, //!< the header before it is unknown, or too old
    BTC_HEADER_INVALID,   //!< it violates the consensus rules, an honest peer doesn't send it
    BTC_HEADER_POSTPONED, //!< its time is too far in the future, or there are too many forks
};

//! One block of the chain, see get_chain of #btc_headers_db_interface.
typedef struct btc_chain_entry_ {
    uint256 hash;       //!< of the block
    uint32_t timestamp; //!< of the block, seconds since 1970
} btc_chain_entry;

//! The functions of a database for headers. Another one can replace #btc_headers_db_interface_file.
typedef struct btc_headers_db_interface_ {
    //! Create the database. The chain only consists of the genesis block
    void* (*init)(const btc_chainparams* chainparams, bool inmem_only);

    //! Free the database
    void (*free)(void* db);

    //! Load the headers of a file, and create it if it doesn't exist. Has to be called before anything is connected.
    //!
    //! `NULL` means headers.db in the directory of Bitcoin Core. Does nothing if inmem_only. Returns false if the file
    //! can't be used, it isn't modified in this case
    bool (*load)(void* db, const char* filename);

    //! Add hashes of the chain to a list, from the tip back to the start. Create it with `vector_new(8, btc_free)`
    void (*fill_blocklocator_tip)(void* db, vector* blocklocators);

    //! Add a header. index_out is `NULL` unless the result is BTC_HEADER_CONNECTED or BTC_HEADER_KNOWN
    enum btc_headers_db_result (*connect_hdr)(void* db, const btc_block_header* header, btc_blockindex** index_out);

    //! Check a header without adding it. The result is what connect_hdr would return, or BTC_HEADER_KNOWN for all known
    //! headers
    enum btc_headers_db_result (*check_hdr)(void* db, const btc_block_header* header);

    //! Get the chain tip, never `NULL`
    btc_blockindex* (*getchaintip)(void* db);

    //! Get a header by its hash, `NULL` if it isn't in memory. It can be part of a fork
    btc_blockindex* (*find)(void* db, const uint256 hash);

    //! Go back to the header before the tip, returns false if it isn't in memory.
    //!
    //! The old tip is only forgotten as the tip: connecting it again works, and it is also the tip after the next load
    bool (*disconnect_tip)(void* db);

    //! Returns true if the chain starts at a checkpoint and not at the genesis block
    bool (*has_checkpoint_start)(void* db);

    //! Start at a checkpoint instead of the genesis block, its height must be a multiple of BTC_DIFFICULTY_INTERVAL.
    //! Returns false if there are already other headers
    bool (*set_checkpoint_start)(void* db, const btc_checkpoint* checkpoint);

    //! Make sure that all headers are on the disk. This is slow, call it once after connecting many headers.
    //!
    //! Returns false if a header couldn't be written since the start, then the rest is only in memory
    bool (*commit)(void* db);

    //! Get the reason why load has failed, never `NULL`
    const char* (*last_error)(void* db);

    //! Get the hash of a block in the chain of the tip.
    //!
    //! Returns false if there is no such block, or if it is too old and only in memory: without a file, the database
    //! forgets old headers. Reads the file from the end, so call it for single blocks and not in a loop
    bool (*get_hash)(void* db, uint32_t height, uint256 hash_out);

    //! Get all blocks of the chain from a height up to the tip, in this order. Reads the file only once.
    //!
    //! The list has to be freed with btc_free(). Returns `NULL` (and the count 0) in the same cases as get_hash
    btc_chain_entry* (*get_chain)(void* db, uint32_t height, size_t* count_out);

    //! Get the height of the first block that the database knows: 0, or the one of the checkpoint
    uint32_t (*get_start_height)(void* db);
} btc_headers_db_interface;

LIBBTC_END_DECL

#endif // __LIBBTC_HEADERSDB_H__
