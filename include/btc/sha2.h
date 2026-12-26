/*

 The MIT License (MIT)

 Copyright (c) 2026 libbtc developers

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
//! @ingroup primitives
//! SHA256 and SHA512.
//!
//! For a single buffer, use btc_sha256_raw(). For more than one, call init, then update for each part, and final. A
//! context can be copied, to continue from the same position more than once. btc_hash() is the double SHA256.

#ifndef __LIBBTC_SHA2_H__
#define __LIBBTC_SHA2_H__

#include "btc.h"

#include <stddef.h>
#include <stdint.h>

//! SHA256 works with blocks of this many bytes
#define BTC_SHA256_BLOCK_LENGTH 64
//! Size of a SHA256 in bytes
#define BTC_SHA256_DIGEST_LENGTH 32
//! SHA512 works with blocks of this many bytes
#define BTC_SHA512_BLOCK_LENGTH 128
//! Size of a SHA512 in bytes
#define BTC_SHA512_DIGEST_LENGTH 64

LIBBTC_BEGIN_DECL

//! The state of a SHA256 that isn't finished. Only use it with the functions.
typedef struct btc_sha256_ctx_ {
    uint32_t state[8];                       //!< the hash of all complete blocks
    uint64_t bytes;                          //!< the length of the data so far
    uint8_t buffer[BTC_SHA256_BLOCK_LENGTH]; //!< the last block, as long as it isn't complete
} btc_sha256_ctx;

//! The state of a SHA512 that isn't finished. Only use it with the functions.
typedef struct btc_sha512_ctx_ {
    uint64_t state[8];                       //!< the hash of all complete blocks
    uint64_t bytes;                          //!< the length of the data so far
    uint8_t buffer[BTC_SHA512_BLOCK_LENGTH]; //!< the last block, as long as it isn't complete
} btc_sha512_ctx;

//! Start a SHA256.
LIBBTC_API void btc_sha256_init(btc_sha256_ctx* ctx);
//! Add data to a SHA256.
LIBBTC_API void btc_sha256_update(btc_sha256_ctx* ctx, const uint8_t* data, size_t len);
//! Get the result. It erases the context, so call btc_sha256_init() before using it again.
LIBBTC_API void btc_sha256_final(btc_sha256_ctx* ctx, uint8_t digest[BTC_SHA256_DIGEST_LENGTH]);
//! Get the SHA256 of a single buffer.
//!
//! @param digest can overlap with data
LIBBTC_API void btc_sha256_raw(const uint8_t* data, size_t len, uint8_t digest[BTC_SHA256_DIGEST_LENGTH]);

//! Start a tagged hash (BIP340): SHA256(SHA256(tag) || SHA256(tag) || data).
//!
//! Continue with btc_sha256_update() and btc_sha256_final(). btc_tagged_hash() does everything for a single buffer.
//!
//! @param tag a C string such as `TapLeaf`
LIBBTC_API void btc_sha256_init_tagged(btc_sha256_ctx* ctx, const char* tag);

//! Start a SHA512.
LIBBTC_API void btc_sha512_init(btc_sha512_ctx* ctx);
//! Add data to a SHA512.
LIBBTC_API void btc_sha512_update(btc_sha512_ctx* ctx, const uint8_t* data, size_t len);
//! Get the result. It erases the context, so call btc_sha512_init() before using it again.
LIBBTC_API void btc_sha512_final(btc_sha512_ctx* ctx, uint8_t digest[BTC_SHA512_DIGEST_LENGTH]);
//! Get the SHA512 of a single buffer.
//!
//! @param digest can overlap with data
LIBBTC_API void btc_sha512_raw(const uint8_t* data, size_t len, uint8_t digest[BTC_SHA512_DIGEST_LENGTH]);

LIBBTC_END_DECL

#endif // __LIBBTC_SHA2_H__
