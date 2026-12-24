/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Helpers for the source files of btc_net */

#ifndef __LIBBTC_NET_UTILS_H__
#define __LIBBTC_NET_UTILS_H__

#include <string.h>

#include <btc/btc.h>
#include <btc/random.h>

/* nonces must not be predictable, but they are not worth failing for */
static inline void random_nonce(void* nonce_out, uint32_t len)
{
    if (!btc_random_bytes(nonce_out, len, 0))
        memset(nonce_out, 0, len);
}

#endif // __LIBBTC_NET_UTILS_H__
