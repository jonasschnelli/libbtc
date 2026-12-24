/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* ChaCha20-Poly1305 (RFC 8439): encrypts data, and notices if somebody has changed it.

   NEVER USE THE SAME KEY AND NONCE FOR TWO DIFFERENT MESSAGES. Whoever sees both can calculate parts of them, and
   can forge others. The nonce isn't secret, it can be a counter. If a key is only used for one message, it can be
   zero. Don't choose it at random if the same key encrypts many messages, 12 bytes are too short for that.

   A password isn't a key. Make one with btc_scrypt. */

#ifndef __LIBBTC_CHACHA20POLY1305_H__
#define __LIBBTC_CHACHA20POLY1305_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

#define BTC_CHACHA20POLY1305_KEY_LENGTH 32
#define BTC_CHACHA20POLY1305_NONCE_LENGTH 12
#define BTC_CHACHA20POLY1305_TAG_LENGTH 16

//! Encrypt len bytes. cipher_out needs room for BTC_CHACHA20POLY1305_TAG_LENGTH bytes more, and can be the same
//! buffer as plain. aad (can be NULL if aad_len is 0) isn't encrypted and isn't part of the result, but decrypting only
//! works with the same one. Only returns false if a pointer is missing, or for more than 256 GB
LIBBTC_API bool btc_chacha20poly1305_encrypt(const uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH], const uint8_t nonce[BTC_CHACHA20POLY1305_NONCE_LENGTH], const uint8_t* aad, size_t aad_len, const uint8_t* plain, size_t len, uint8_t* cipher_out);

//! Decrypt cipher_len bytes, the tag at the end included. plain_out gets BTC_CHACHA20POLY1305_TAG_LENGTH bytes less, and
//! can be the same buffer as cipher. Returns false if the key, the nonce, aad or one bit of the data is wrong. Then
//! plain_out is filled with zeros
LIBBTC_API bool btc_chacha20poly1305_decrypt(const uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH], const uint8_t nonce[BTC_CHACHA20POLY1305_NONCE_LENGTH], const uint8_t* aad, size_t aad_len, const uint8_t* cipher, size_t cipher_len, uint8_t* plain_out);

LIBBTC_END_DECL

#endif // __LIBBTC_CHACHA20POLY1305_H__
