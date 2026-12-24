/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* HMAC in three steps, for functions that use the same key many times: start once, then work with copies of the two
   contexts. inner gets the message. The caller has to erase the contexts, except for those that it passes to finish. */

#ifndef __LIBBTC_HMAC_INTERNAL_H__
#define __LIBBTC_HMAC_INTERNAL_H__

#include <btc/sha2.h>

void btc_hmac_sha256_start(btc_sha256_ctx* inner, btc_sha256_ctx* outer, const uint8_t* key, size_t keylen);
void btc_hmac_sha256_finish(btc_sha256_ctx* inner, btc_sha256_ctx* outer, uint8_t hmac[BTC_SHA256_DIGEST_LENGTH]);
void btc_hmac_sha512_start(btc_sha512_ctx* inner, btc_sha512_ctx* outer, const uint8_t* key, size_t keylen);
void btc_hmac_sha512_finish(btc_sha512_ctx* inner, btc_sha512_ctx* outer, uint8_t hmac[BTC_SHA512_DIGEST_LENGTH]);

#endif // __LIBBTC_HMAC_INTERNAL_H__
