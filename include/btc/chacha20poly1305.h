/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup primitives
//! ChaCha20-Poly1305 (RFC 8439): encryption that also detects every change of the data.
//!
//! **Never use a nonce twice with the same key.** Someone who sees both results could learn something about the data, and
//! could change it without being detected. A counter is a good nonce. For a key from a password, see btc_scrypt().

#ifndef __LIBBTC_CHACHA20POLY1305_H__
#define __LIBBTC_CHACHA20POLY1305_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! Size of the key in bytes
#define BTC_CHACHA20POLY1305_KEY_LENGTH 32
//! Size of the nonce in bytes
#define BTC_CHACHA20POLY1305_NONCE_LENGTH 12
//! Size of the tag at the end of the encrypted data in bytes
#define BTC_CHACHA20POLY1305_TAG_LENGTH 16

//! Encrypt len bytes.
//!
//! @param aad data that isn't encrypted and isn't part of the result, but decrypting only works with the same one. Can be
//!   `NULL` if aad_len is 0
//! @param cipher_out needs room for BTC_CHACHA20POLY1305_TAG_LENGTH bytes more than len. Can be the same buffer as plain
//! @return only false if a pointer is missing, or for more than 256 GB
LIBBTC_API bool btc_chacha20poly1305_encrypt(const uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH], const uint8_t nonce[BTC_CHACHA20POLY1305_NONCE_LENGTH], const uint8_t* aad, size_t aad_len, const uint8_t* plain, size_t len, uint8_t* cipher_out);

//! Decrypt cipher_len bytes, the tag at the end included.
//!
//! @param plain_out gets BTC_CHACHA20POLY1305_TAG_LENGTH bytes less than cipher_len. Can be the same buffer as cipher
//! @return false if the key, the nonce, aad or one bit of the data is wrong. Then plain_out is filled with zeros
LIBBTC_API bool btc_chacha20poly1305_decrypt(const uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH], const uint8_t nonce[BTC_CHACHA20POLY1305_NONCE_LENGTH], const uint8_t* aad, size_t aad_len, const uint8_t* cipher, size_t cipher_len, uint8_t* plain_out);

LIBBTC_END_DECL

#endif // __LIBBTC_CHACHA20POLY1305_H__
