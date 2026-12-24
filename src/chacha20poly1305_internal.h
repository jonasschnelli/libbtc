/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The two parts of ChaCha20-Poly1305. They have their own test vectors, but an application shouldn't use them alone:
   without Poly1305, nobody notices a changed message, and a key of Poly1305 is only good for one message. */

#ifndef __LIBBTC_CHACHA20POLY1305_INTERNAL_H__
#define __LIBBTC_CHACHA20POLY1305_INTERNAL_H__

#include "internal.h"

#include <stddef.h>
#include <stdint.h>

#define POLY1305_BLOCK_LENGTH 16
#define POLY1305_KEY_LENGTH 32
#define POLY1305_TAG_LENGTH 16

typedef struct poly1305_ctx_ {
    uint32_t r[5]; /* 26 bits each, also in h */
    uint32_t h[5];
    uint32_t pad[4];
    size_t leftover; /* bytes in buffer */
    uint8_t buffer[POLY1305_BLOCK_LENGTH];
} poly1305_ctx;

/* XOR len bytes with the key stream, which starts at the block with the number counter. in and out can be the same.
   The caller makes sure that the counter doesn't overflow */
LIBBTC_TEST_API void btc_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, const uint8_t* in, size_t len, uint8_t* out);

LIBBTC_TEST_API void btc_poly1305_init(poly1305_ctx* ctx, const uint8_t key[POLY1305_KEY_LENGTH]);
LIBBTC_TEST_API void btc_poly1305_update(poly1305_ctx* ctx, const uint8_t* data, size_t len);
/* also erases the context */
LIBBTC_TEST_API void btc_poly1305_final(poly1305_ctx* ctx, uint8_t tag[POLY1305_TAG_LENGTH]);

#endif // __LIBBTC_CHACHA20POLY1305_INTERNAL_H__
