/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* scrypt (RFC 7914) makes a key from a password.

   People choose short passwords, and an attacker can try many of them. scrypt can't prevent that, but it makes each
   try slow, and it needs so much memory that a graphics card or a special chip doesn't help much. */

#ifndef __LIBBTC_SCRYPT_H__
#define __LIBBTC_SCRYPT_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! Write out_len bytes to out, for example 32 for a key.
//! - salt: random bytes, 16 are enough. They aren't secret. Every password needs new ones, otherwise an attacker can try
//!   a password for many users at once
//! - n: how much work and memory, a power of 2. The memory is n * r * 128 bytes. 131072 (2^17) and r = 8 need 128 MB
//! - r: the size of a block, usually 8
//! - p: repeats everything p times without more memory, usually 1
//!
//! password can be NULL if password_len is 0, the same for the salt. Returns false if a parameter is invalid, or if a
//! memory mapper returns NULL (see memory.h). Then out is unchanged.
//! The time doesn't depend on the password, but the memory addresses do. This is a part of scrypt: a program on the
//! same computer that can observe the cache could learn something about it
LIBBTC_API bool btc_scrypt(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint64_t n, uint32_t r, uint32_t p, uint8_t* out, size_t out_len);

LIBBTC_END_DECL

#endif // __LIBBTC_SCRYPT_H__
