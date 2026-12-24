/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/pbkdf2.h>

#include <string.h>

#include <btc/memory.h>
#include <btc/sha2.h>

#include "crypto_common.h"
#include "hmac_internal.h"

/* the number of a block has 32 bits, and starts with 1 */
static const uint64_t MAX_BLOCKS = 0xffffffff;

bool btc_pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint32_t iterations, uint8_t* out, size_t out_len)
{
    if ((!password && password_len > 0) || (!salt && salt_len > 0) || !out || iterations == 0 || out_len > MAX_BLOCKS * BTC_SHA256_DIGEST_LENGTH)
        return false;

    /* the password is the key of every HMAC, and all blocks start with the salt */
    btc_sha256_ctx inner_start, outer_start, salted, inner, outer;
    uint8_t number[4], u[BTC_SHA256_DIGEST_LENGTH], block[BTC_SHA256_DIGEST_LENGTH];
    btc_hmac_sha256_start(&inner_start, &outer_start, password, password_len);
    salted = inner_start;
    if (salt_len > 0)
        btc_sha256_update(&salted, salt, salt_len);

    for (uint32_t i = 1; out_len > 0; i++) {
        inner = salted;
        outer = outer_start;
        write_be32(number, i);
        btc_sha256_update(&inner, number, sizeof(number));
        btc_hmac_sha256_finish(&inner, &outer, u);
        memcpy(block, u, sizeof(block));
        for (uint32_t j = 1; j < iterations; j++) {
            inner = inner_start;
            outer = outer_start;
            btc_sha256_update(&inner, u, sizeof(u));
            btc_hmac_sha256_finish(&inner, &outer, u);
            for (size_t k = 0; k < sizeof(block); k++)
                block[k] ^= u[k];
        }
        const size_t size = out_len < sizeof(block) ? out_len : sizeof(block);
        memcpy(out, block, size);
        out += size;
        out_len -= size;
    }
    btc_mem_zero(&inner_start, sizeof(inner_start));
    btc_mem_zero(&outer_start, sizeof(outer_start));
    btc_mem_zero(&salted, sizeof(salted));
    btc_mem_zero(u, sizeof(u));
    btc_mem_zero(block, sizeof(block));
    return true;
}

bool btc_pbkdf2_hmac_sha512(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint32_t iterations, uint8_t* out, size_t out_len)
{
    if ((!password && password_len > 0) || (!salt && salt_len > 0) || !out || iterations == 0 || out_len > MAX_BLOCKS * BTC_SHA512_DIGEST_LENGTH)
        return false;

    /* the password is the key of every HMAC, and all blocks start with the salt */
    btc_sha512_ctx inner_start, outer_start, salted, inner, outer;
    uint8_t number[4], u[BTC_SHA512_DIGEST_LENGTH], block[BTC_SHA512_DIGEST_LENGTH];
    btc_hmac_sha512_start(&inner_start, &outer_start, password, password_len);
    salted = inner_start;
    if (salt_len > 0)
        btc_sha512_update(&salted, salt, salt_len);

    for (uint32_t i = 1; out_len > 0; i++) {
        inner = salted;
        outer = outer_start;
        write_be32(number, i);
        btc_sha512_update(&inner, number, sizeof(number));
        btc_hmac_sha512_finish(&inner, &outer, u);
        memcpy(block, u, sizeof(block));
        for (uint32_t j = 1; j < iterations; j++) {
            inner = inner_start;
            outer = outer_start;
            btc_sha512_update(&inner, u, sizeof(u));
            btc_hmac_sha512_finish(&inner, &outer, u);
            for (size_t k = 0; k < sizeof(block); k++)
                block[k] ^= u[k];
        }
        const size_t size = out_len < sizeof(block) ? out_len : sizeof(block);
        memcpy(out, block, size);
        out += size;
        out_len -= size;
    }
    btc_mem_zero(&inner_start, sizeof(inner_start));
    btc_mem_zero(&outer_start, sizeof(outer_start));
    btc_mem_zero(&salted, sizeof(salted));
    btc_mem_zero(u, sizeof(u));
    btc_mem_zero(block, sizeof(block));
    return true;
}
