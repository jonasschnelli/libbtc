/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Blocks of the main network that are known to be part of the chain */

#ifndef __LIBBTC_CHECKPOINTS_H__
#define __LIBBTC_CHECKPOINTS_H__

#include <btc/btc.h>

LIBBTC_BEGIN_DECL

typedef struct btc_checkpoint_ {
    uint32_t height;
    const char* hash;
    uint32_t timestamp;
    uint32_t target;
} btc_checkpoint;

/* the first one is the genesis block. The size is part of the type, so that sizeof works */
LIBBTC_API extern const btc_checkpoint btc_mainnet_checkpoint_array[49];

LIBBTC_END_DECL

#endif // __LIBBTC_CHECKPOINTS_H__
