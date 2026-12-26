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
//! @ingroup primitives
//! The hashes of Bitcoin with 32 bytes, and what is often necessary to work with them.
//!
//! sha2.h has functions for data that isn't in a single buffer.

#ifndef __LIBBTC_HASH_H__
#define __LIBBTC_HASH_H__

#include "btc.h"
#include "cstr.h"
#include "memory.h"
#include "sha2.h"
#include "vector.h"

LIBBTC_BEGIN_DECL

//! Does the hash only consist of zeros?
static inline bool btc_hash_is_empty(const uint256 hash)
{
    return hash[0] == 0 && !memcmp(hash, hash + 1, BTC_HASH_LENGTH - 1);
}

//! Set a hash to zeros. Use btc_mem_zero() to erase a secret.
static inline void btc_hash_clear(uint256 hash)
{
    memset(hash, 0, BTC_HASH_LENGTH);
}

//! Are both the same? The time depends on the content, so don't use it for secrets.
static inline bool btc_hash_equal(const uint256 hash_a, const uint256 hash_b)
{
    return (memcmp(hash_a, hash_b, BTC_HASH_LENGTH) == 0);
}

//! Copy a hash.
static inline void btc_hash_set(uint256 hash_dest, const uint256 hash_src)
{
    memcpy(hash_dest, hash_src, BTC_HASH_LENGTH);
}

//! Get the double SHA256, the usual hash of Bitcoin for transactions, blocks and checksums.
static inline void btc_hash(const unsigned char* datain, size_t length, uint256 hashout)
{
    btc_sha256_raw(datain, length, hashout);
    btc_sha256_raw(hashout, BTC_SHA256_DIGEST_LENGTH, hashout);
}

//! Get the single SHA256, for example of the witness script for P2WSH.
static inline void btc_hash_sngl_sha256(const unsigned char* datain, size_t length, uint256 hashout)
{
    btc_sha256_raw(datain, length, hashout);
}

//! Get a tagged hash (BIP340), as used by Taproot and Schnorr signatures.
//!
//! @param tag a C string such as `TapTweak`
static inline void btc_tagged_hash(const char* tag, const unsigned char* datain, size_t length, uint256 hashout)
{
    btc_sha256_ctx ctx;
    btc_sha256_init_tagged(&ctx, tag);
    btc_sha256_update(&ctx, datain, length);
    btc_sha256_final(&ctx, hashout);
}

LIBBTC_END_DECL

#endif // __LIBBTC_HASH_H__
