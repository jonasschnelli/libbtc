/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Written from the description in RFC 7914. The names of the functions and variables are the same as there.

   The RFC works with bytes. Here, a block is an array of integers with 32 bits, 32 * r of them. They are only converted
   at the start and at the end. */

#include <btc/scrypt.h>

#include <string.h>

#include <btc/memory.h>
#include <btc/pbkdf2.h>

#include "crypto_common.h"

/* r * p has to be smaller */
static const uint64_t MAX_R_P = (uint64_t)1 << 30;

static inline uint32_t rotl32(uint32_t x, int n)
{
    return x << n | x >> (32 - n);
}

static inline void quarter_round(uint32_t* x, int a, int b, int c, int d)
{
    x[b] ^= rotl32(x[a] + x[d], 7);
    x[c] ^= rotl32(x[b] + x[a], 9);
    x[d] ^= rotl32(x[c] + x[b], 13);
    x[a] ^= rotl32(x[d] + x[c], 18);
}

/* x = Salsa20/8(x ^ in) */
static void salsa20_8_xor(uint32_t x[16], const uint32_t in[16])
{
    uint32_t start[16];
    for (int i = 0; i < 16; i++)
        start[i] = x[i] ^= in[i];
    for (int i = 0; i < 4; i++) {
        quarter_round(x, 0, 4, 8, 12);
        quarter_round(x, 5, 9, 13, 1);
        quarter_round(x, 10, 14, 2, 6);
        quarter_round(x, 15, 3, 7, 11);
        quarter_round(x, 0, 1, 2, 3);
        quarter_round(x, 5, 6, 7, 4);
        quarter_round(x, 10, 11, 8, 9);
        quarter_round(x, 15, 12, 13, 14);
    }
    for (int i = 0; i < 16; i++)
        x[i] += start[i];
}

/* out = scryptBlockMix(in). The parts with an even number come first, then the odd ones */
static void block_mix(const uint32_t* in, uint32_t* out, size_t r)
{
    uint32_t x[16];
    memcpy(x, in + (2 * r - 1) * 16, sizeof(x));
    for (size_t i = 0; i < 2 * r; i++) {
        salsa20_8_xor(x, in + i * 16);
        memcpy(out + (i / 2 + (i % 2) * r) * 16, x, sizeof(x));
    }
}

/* Replaces the 128 * r bytes of b. v has room for n blocks, x and y for one */
static void ro_mix(uint8_t* b, size_t r, size_t n, uint32_t* v, uint32_t* x, uint32_t* y)
{
    const size_t words = 32 * r;
    /* each block of v is the mix of the one before */
    for (size_t i = 0; i < words; i++)
        v[i] = read_le32(b + 4 * i);
    for (size_t i = 1; i < n; i++)
        block_mix(v + (i - 1) * words, v + i * words, r);
    block_mix(v + (n - 1) * words, x, r);

    /* The content of x decides which block comes next, so all of them have to be in memory */
    for (size_t i = 0; i < n; i++) {
        const uint32_t* last = x + (2 * r - 1) * 16;
        const size_t j = (size_t)(((uint64_t)last[1] << 32 | last[0]) & (n - 1));
        for (size_t k = 0; k < words; k++)
            y[k] = x[k] ^ v[j * words + k];
        block_mix(y, x, r);
    }
    for (size_t i = 0; i < words; i++)
        write_le32(b + 4 * i, x[i]);
}

bool btc_scrypt(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint64_t n, uint32_t r, uint32_t p, uint8_t* out, size_t out_len)
{
    if ((!password && password_len > 0) || (!salt && salt_len > 0) || !out)
        return false;
    /* a power of 2, and below 2^(16 * r), which only matters for small values of r */
    if (n < 2 || (n & (n - 1)) != 0 || (r < 4 && n >> (16 * r) != 0))
        return false;
    if (r == 0 || p == 0 || (uint64_t)r * p >= MAX_R_P)
        return false;
    /* everything has to fit into the memory: p blocks for b, n for v, and 2 for x and y */
    const uint64_t block_size = 128 * (uint64_t)r;
    if (n + 2 > SIZE_MAX / block_size || p > SIZE_MAX / block_size)
        return false;

    const size_t b_size = (size_t)(p * block_size);
    const size_t v_size = (size_t)((n + 2) * block_size);
    bool ok = false;
    uint8_t* b = btc_malloc(b_size);
    uint32_t* v = btc_malloc(v_size);
    if (b && v && btc_pbkdf2_hmac_sha256(password, password_len, salt, salt_len, 1, b, b_size)) {
        uint32_t* x = v + (size_t)n * 32 * r;
        for (uint32_t i = 0; i < p; i++)
            ro_mix(b + i * (size_t)block_size, r, (size_t)n, v, x, x + 32 * (size_t)r);
        /* also checks out_len, with the limit of the RFC */
        ok = btc_pbkdf2_hmac_sha256(password, password_len, b, b_size, 1, out, out_len);
    }
    /* Without the slow part, b is only one step away from the password */
    btc_mem_zero(b, b_size);
    btc_mem_zero(v, v_size);
    btc_free(b);
    btc_free(v);
    return ok;
}
