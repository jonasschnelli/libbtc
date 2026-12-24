/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The encodings of serialize.h, but directly into a hash, without a buffer */

#ifndef __LIBBTC_SERIALIZE_INTERNAL_H__
#define __LIBBTC_SERIALIZE_INTERNAL_H__

#include <btc/cstr.h>
#include <btc/sha2.h>

#include "internal.h"

/* the lowest len bytes of a number in little endian */
LIBBTC_TEST_API void btc_sha256_update_le(btc_sha256_ctx* ctx, uint64_t value, size_t len);
/* a CompactSize, like ser_varlen */
LIBBTC_TEST_API void btc_sha256_update_varlen(btc_sha256_ctx* ctx, uint64_t vlen);
/* a string with its length, like ser_varstr. NULL is an empty string */
LIBBTC_TEST_API void btc_sha256_update_varstr(btc_sha256_ctx* ctx, const cstring* s);

#endif // __LIBBTC_SERIALIZE_INTERNAL_H__
