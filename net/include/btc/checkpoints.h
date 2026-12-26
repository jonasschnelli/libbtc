/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup net_api
//! Blocks of the main network that are known to be part of the chain.

#ifndef __LIBBTC_CHECKPOINTS_H__
#define __LIBBTC_CHECKPOINTS_H__

#include <btc/btc.h>

LIBBTC_BEGIN_DECL

//! A block that is known to be part of the chain.
typedef struct btc_checkpoint_ {
    uint32_t height;    //!< its height
    const char* hash;   //!< the usual text of its hash, see utils_uint256_sethex()
    uint32_t timestamp; //!< its time, seconds since 1970
    uint32_t target;    //!< the target of its proof of work, in the format of a block header
} btc_checkpoint;

//! The checkpoints of the main network, the first one is the genesis block.
//!
//! The size is part of the type, so that `sizeof` works.
LIBBTC_API extern const btc_checkpoint btc_mainnet_checkpoint_array[49];

LIBBTC_END_DECL

#endif // __LIBBTC_CHECKPOINTS_H__
