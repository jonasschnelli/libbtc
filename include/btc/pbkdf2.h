/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* PBKDF2 (RFC 8018), a slow way to make a key from a password.

   It is here because standards need it, such as scrypt and BIP39. To protect something with a password, use
   btc_scrypt: a graphics card can try many passwords at the same time with PBKDF2. */

#ifndef __LIBBTC_PBKDF2_H__
#define __LIBBTC_PBKDF2_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! Write out_len bytes to out. password can be NULL if password_len is 0, the same for the salt. Only returns false if a
//! pointer is missing, if iterations is 0, or for more than 2^32 - 1 blocks (32 or 64 bytes). Then out is unchanged
LIBBTC_API bool btc_pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint32_t iterations, uint8_t* out, size_t out_len);
LIBBTC_API bool btc_pbkdf2_hmac_sha512(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint32_t iterations, uint8_t* out, size_t out_len);

LIBBTC_END_DECL

#endif // __LIBBTC_PBKDF2_H__
