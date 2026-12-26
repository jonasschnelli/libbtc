/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup net_api
//! The consensus rules an SPV client can check without the UTXO set: proof of work, difficulty, and the merkle root of a
//! block.
//!
//! Targets and amounts of work are numbers with 256 bits. They are stored like hashes (#uint256), which is little endian.

#ifndef __LIBBTC_VALIDATION_H__
#define __LIBBTC_VALIDATION_H__

#include <btc/btc.h>
#include <btc/chainparams.h>

LIBBTC_BEGIN_DECL

//! The difficulty can change after this number of blocks
#define BTC_DIFFICULTY_INTERVAL 2016
//! The time these blocks should need, in seconds
#define BTC_DIFFICULTY_TIMESPAN (14 * 24 * 60 * 60)

//! Decode the compact form of a target, as it is in a block header.
//!
//! @return false (and zeros) if it is negative, zero or has more than 256 bits
LIBBTC_API bool btc_target_from_bits(uint32_t bits, uint256 target_out);

//! Encode a target. Only the first 2 or 3 bytes of the number are kept.
LIBBTC_API uint32_t btc_target_to_bits(const uint256 target);

//! Compare two numbers.
//!
//! @return -1 (a < b), 0 (a == b) or 1 (a > b)
LIBBTC_API int btc_target_compare(const uint256 a, const uint256 b);

//! Check if a block hash satisfies the target, and if the chain allows such an easy target.
LIBBTC_API bool btc_check_proof_of_work(const uint256 hash, uint32_t bits, const btc_chainparams* chainparams);

//! Add the average number of hashes that a block with this target needs to work.
//!
//! @return false (and doesn't change work) if bits is invalid or if the sum doesn't fit
LIBBTC_API bool btc_chainwork_add(uint256 work, uint32_t bits);

//! Get the target for the next BTC_DIFFICULTY_INTERVAL blocks.
//!
//! @param first_time the timestamp of the first block of the interval before
//! @param last_time the timestamp of the last block of the interval before
//! @param bits the target of the last block
LIBBTC_API uint32_t btc_next_target_bits(uint32_t first_time, uint32_t last_time, uint32_t bits, const btc_chainparams* chainparams);

//! Calculate the merkle root of transaction IDs. Needs no memory.
//!
//! @param hashes are overwritten
//! @return false if there are no hashes, or if two equal ones follow each other: such a list has the same root as a shorter
//!   one, so a peer could make a valid block look invalid (CVE-2012-2459)
LIBBTC_API bool btc_merkle_root(uint256* hashes, size_t count, uint256 root_out);

LIBBTC_END_DECL

#endif // __LIBBTC_VALIDATION_H__
