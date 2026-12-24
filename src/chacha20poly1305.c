/*

 The MIT License (MIT)

 Copyright (c) 2017-present The Bitcoin Core developers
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

/* C port of src/crypto/chacha20.cpp, poly1305.cpp and chacha20poly1305.cpp of Bitcoin Core v32.1. They are based on the
   public domain code of D. J. Bernstein (ChaCha20) and Andrew Moon (poly1305-donna-32.h).

   No branch and no memory address depends on a secret, so the time doesn't tell anything about it. */

#include <btc/chacha20poly1305.h>

#include <string.h>

#include <btc/memory.h>

#include "chacha20poly1305_internal.h"
#include "crypto_common.h"

#define CHACHA20_BLOCK_LENGTH 64

/* the first block makes the key for Poly1305, and the counter has 32 bits */
static const uint64_t MAX_LENGTH = (uint64_t)0xffffffff * CHACHA20_BLOCK_LENGTH;

/* =================================== */
/* CHACHA20 */
/* =================================== */

static inline uint32_t rotl32(uint32_t x, int n)
{
    return x << n | x >> (32 - n);
}

static inline void quarter_round(uint32_t* x, int a, int b, int c, int d)
{
    x[a] += x[b];
    x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] += x[d];
    x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] += x[b];
    x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] += x[d];
    x[b] = rotl32(x[b] ^ x[c], 7);
}

static void chacha20_block(const uint32_t state[16], uint8_t out[CHACHA20_BLOCK_LENGTH])
{
    uint32_t x[16];
    memcpy(x, state, sizeof(x));
    for (int i = 0; i < 10; i++) {
        quarter_round(x, 0, 4, 8, 12);
        quarter_round(x, 1, 5, 9, 13);
        quarter_round(x, 2, 6, 10, 14);
        quarter_round(x, 3, 7, 11, 15);
        quarter_round(x, 0, 5, 10, 15);
        quarter_round(x, 1, 6, 11, 12);
        quarter_round(x, 2, 7, 8, 13);
        quarter_round(x, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++)
        write_le32(out + 4 * i, x[i] + state[i]);
    btc_mem_zero(x, sizeof(x));
}

void btc_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, const uint8_t* in, size_t len, uint8_t* out)
{
    uint8_t block[CHACHA20_BLOCK_LENGTH];
    /* "expand 32-byte k" */
    uint32_t state[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; i++)
        state[4 + i] = read_le32(key + 4 * i);
    state[12] = counter;
    for (int i = 0; i < 3; i++)
        state[13 + i] = read_le32(nonce + 4 * i);

    for (size_t pos = 0; pos < len; pos += CHACHA20_BLOCK_LENGTH) {
        const size_t size = len - pos < sizeof(block) ? len - pos : sizeof(block);
        chacha20_block(state, block);
        state[12]++;
        for (size_t i = 0; i < size; i++)
            out[pos + i] = in[pos + i] ^ block[i];
    }
    btc_mem_zero(state, sizeof(state));
    btc_mem_zero(block, sizeof(block));
}

/* =================================== */
/* POLY1305 */
/* =================================== */

void btc_poly1305_init(poly1305_ctx* ctx, const uint8_t key[POLY1305_KEY_LENGTH])
{
    memset(ctx, 0, sizeof(*ctx));

    /* r &= 0xffffffc0ffffffc0ffffffc0fffffff */
    ctx->r[0] = read_le32(key) & 0x3ffffff;
    ctx->r[1] = (read_le32(key + 3) >> 2) & 0x3ffff03;
    ctx->r[2] = (read_le32(key + 6) >> 4) & 0x3ffc0ff;
    ctx->r[3] = (read_le32(key + 9) >> 6) & 0x3f03fff;
    ctx->r[4] = (read_le32(key + 12) >> 8) & 0x00fffff;

    /* save pad for later */
    for (int i = 0; i < 4; i++)
        ctx->pad[i] = read_le32(key + 16 + 4 * i);
}

/* hibit is 2^128, except for the last block if it isn't complete. len is a multiple of the block length */
static void poly1305_blocks(poly1305_ctx* ctx, const uint8_t* data, size_t len, uint32_t hibit)
{
    const uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];

    for (; len >= POLY1305_BLOCK_LENGTH; data += POLY1305_BLOCK_LENGTH, len -= POLY1305_BLOCK_LENGTH) {
        /* h += data */
        h0 += read_le32(data) & 0x3ffffff;
        h1 += (read_le32(data + 3) >> 2) & 0x3ffffff;
        h2 += (read_le32(data + 6) >> 4) & 0x3ffffff;
        h3 += (read_le32(data + 9) >> 6) & 0x3ffffff;
        h4 += (read_le32(data + 12) >> 8) | hibit;

        /* h *= r */
        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        /* (partial) h %= p */
        d1 += d0 >> 26;
        d2 += d1 >> 26;
        d3 += d2 >> 26;
        d4 += d3 >> 26;
        h0 = ((uint32_t)d0 & 0x3ffffff) + (uint32_t)(d4 >> 26) * 5;
        h1 = ((uint32_t)d1 & 0x3ffffff) + (h0 >> 26);
        h0 &= 0x3ffffff;
        h2 = (uint32_t)d2 & 0x3ffffff;
        h3 = (uint32_t)d3 & 0x3ffffff;
        h4 = (uint32_t)d4 & 0x3ffffff;
    }

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

void btc_poly1305_update(poly1305_ctx* ctx, const uint8_t* data, size_t len)
{
    static const uint32_t hibit = (uint32_t)1 << 24;
    if (len == 0)
        return; /* data can be NULL */

    if (ctx->leftover > 0) {
        const size_t missing = POLY1305_BLOCK_LENGTH - ctx->leftover;
        const size_t size = len < missing ? len : missing;
        memcpy(ctx->buffer + ctx->leftover, data, size);
        ctx->leftover += size;
        data += size;
        len -= size;
        if (ctx->leftover < POLY1305_BLOCK_LENGTH)
            return;
        poly1305_blocks(ctx, ctx->buffer, POLY1305_BLOCK_LENGTH, hibit);
    }
    ctx->leftover = len % POLY1305_BLOCK_LENGTH;
    poly1305_blocks(ctx, data, len - ctx->leftover, hibit);
    memcpy(ctx->buffer, data + len - ctx->leftover, ctx->leftover);
}

void btc_poly1305_final(poly1305_ctx* ctx, uint8_t tag[POLY1305_TAG_LENGTH])
{
    if (ctx->leftover > 0) {
        ctx->buffer[ctx->leftover++] = 1;
        memset(ctx->buffer + ctx->leftover, 0, POLY1305_BLOCK_LENGTH - ctx->leftover);
        poly1305_blocks(ctx, ctx->buffer, POLY1305_BLOCK_LENGTH, 0);
    }

    /* fully carry h */
    uint32_t* h = ctx->h;
    h[2] += h[1] >> 26;
    h[1] &= 0x3ffffff;
    h[3] += h[2] >> 26;
    h[2] &= 0x3ffffff;
    h[4] += h[3] >> 26;
    h[3] &= 0x3ffffff;
    h[0] += (h[4] >> 26) * 5;
    h[4] &= 0x3ffffff;
    h[1] += h[0] >> 26;
    h[0] &= 0x3ffffff;

    /* g = h - p, with p = 2^130 - 5 */
    uint32_t g[5];
    uint32_t carry = 5;
    for (int i = 0; i < 5; i++) {
        g[i] = h[i] + carry;
        carry = g[i] >> 26;
        g[i] &= 0x3ffffff;
    }

    /* select h if h < p, or g if h >= p. Then the last carry is 1 */
    const uint32_t mask = 0 - carry;
    for (int i = 0; i < 5; i++)
        h[i] = (h[i] & ~mask) | (g[i] & mask);

    /* tag = (h + pad) % 2^128 */
    uint64_t sum = (uint64_t)(h[0] | h[1] << 26) + ctx->pad[0];
    write_le32(tag, (uint32_t)sum);
    sum = (uint64_t)(h[1] >> 6 | h[2] << 20) + ctx->pad[1] + (sum >> 32);
    write_le32(tag + 4, (uint32_t)sum);
    sum = (uint64_t)(h[2] >> 12 | h[3] << 14) + ctx->pad[2] + (sum >> 32);
    write_le32(tag + 8, (uint32_t)sum);
    sum = (uint64_t)(h[3] >> 18 | h[4] << 8) + ctx->pad[3] + (sum >> 32);
    write_le32(tag + 12, (uint32_t)sum);

    btc_mem_zero(ctx, sizeof(*ctx));
    btc_mem_zero(g, sizeof(g));
}

/* =================================== */
/* CHACHA20-POLY1305 */
/* =================================== */

/* the data, and zeros up to the end of the block */
static void update_padded(poly1305_ctx* ctx, const uint8_t* data, size_t len)
{
    static const uint8_t zeros[POLY1305_BLOCK_LENGTH] = {0};
    btc_poly1305_update(ctx, data, len);
    btc_poly1305_update(ctx, zeros, (POLY1305_BLOCK_LENGTH - len % POLY1305_BLOCK_LENGTH) % POLY1305_BLOCK_LENGTH);
}

static void compute_tag(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad, size_t aad_len, const uint8_t* cipher, size_t len, uint8_t tag[POLY1305_TAG_LENGTH])
{
    poly1305_ctx ctx;
    uint8_t mac_key[POLY1305_KEY_LENGTH] = {0};
    uint8_t lengths[16];
    btc_chacha20_xor(key, nonce, 0, mac_key, sizeof(mac_key), mac_key);
    btc_poly1305_init(&ctx, mac_key);
    btc_mem_zero(mac_key, sizeof(mac_key));

    update_padded(&ctx, aad, aad_len);
    update_padded(&ctx, cipher, len);
    write_le64(lengths, aad_len);
    write_le64(lengths + 8, len);
    btc_poly1305_update(&ctx, lengths, sizeof(lengths));
    btc_poly1305_final(&ctx, tag);
}

bool btc_chacha20poly1305_encrypt(const uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH], const uint8_t nonce[BTC_CHACHA20POLY1305_NONCE_LENGTH], const uint8_t* aad, size_t aad_len, const uint8_t* plain, size_t len, uint8_t* cipher_out)
{
    if (!key || !nonce || (!aad && aad_len > 0) || (!plain && len > 0) || !cipher_out || len > MAX_LENGTH)
        return false;
    btc_chacha20_xor(key, nonce, 1, plain, len, cipher_out);
    compute_tag(key, nonce, aad, aad_len, cipher_out, len, cipher_out + len);
    return true;
}

bool btc_chacha20poly1305_decrypt(const uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH], const uint8_t nonce[BTC_CHACHA20POLY1305_NONCE_LENGTH], const uint8_t* aad, size_t aad_len, const uint8_t* cipher, size_t cipher_len, uint8_t* plain_out)
{
    if (cipher_len < POLY1305_TAG_LENGTH)
        return false;
    const size_t len = cipher_len - POLY1305_TAG_LENGTH;
    if (!plain_out && len > 0)
        return false;

    uint8_t tag[POLY1305_TAG_LENGTH];
    uint8_t difference = 0xff;
    if (key && nonce && (aad || aad_len == 0) && cipher && len <= MAX_LENGTH) {
        compute_tag(key, nonce, aad, aad_len, cipher, len, tag);
        difference = 0;
        /* memcmp would stop at the first wrong byte, and tell how many are right */
        for (size_t i = 0; i < sizeof(tag); i++)
            difference |= tag[i] ^ cipher[len + i];
        btc_mem_zero(tag, sizeof(tag));
    }
    if (difference != 0) {
        if (len > 0)
            memset(plain_out, 0, len);
        return false;
    }
    btc_chacha20_xor(key, nonce, 1, cipher, len, plain_out);
    return true;
}
