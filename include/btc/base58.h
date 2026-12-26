/**
 * Copyright (c) 2013-2014 Tomas Dzetkulic
 * Copyright (c) 2013-2014 Pavol Rusnak
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included
 * in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 * OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 * ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */

//! @file
//! @ingroup blocks
//! Base58 with and without a checksum, and addresses from a hash.
//!
//! For addresses, the functions of address.h are easier to use.

#ifndef __LIBBTC_BASE58_H__
#define __LIBBTC_BASE58_H__

#include "btc.h"

#include <btc/chainparams.h>

#include <stdint.h>

LIBBTC_BEGIN_DECL

//! Encode data with a checksum of 4 bytes at its end (Base58Check).
//!
//! @param len at most 128
//! @param strsize the size of str
//! @return the length of the string **including the NUL**, or 0 if there is too much data or the buffer is too small
LIBBTC_API int btc_base58_encode_check(const uint8_t* data, int len, char* str, int strsize);
//! Decode a text with a checksum (Base58Check).
//!
//! **Always compare the result with the length you expect.**
//!
//! @param data only gets the data without the checksum, and doesn't change if it fails
//! @param datalen the size of data, more than 128 bytes aren't used
//! @return the length of the decoded data **plus 4** for the checksum, or 0 if the text or the checksum is wrong, or if the
//!   buffer is too small
LIBBTC_API int btc_base58_decode_check(const char* str, uint8_t* data, size_t datalen);

//! Encode data without a checksum.
//!
//! @param b58sz the size of b58. It becomes the length of the string including the NUL, also if the buffer is too small
//! @return 1, or 0 if the buffer is too small
LIBBTC_API int btc_base58_encode(char* b58, size_t* b58sz, const void* data, size_t binsz);
//! Decode a text without a checksum.
//!
//! @param bin the result is **at the end** of this buffer, with zeros in front of it
//! @param binszp the size of bin. It becomes the length of the result, so it starts at `bin + old size - new size`
//! @param b58 leading or trailing spaces aren't allowed
//! @return 1, or 0 if the text isn't Base58 or the buffer is too small
LIBBTC_API int btc_base58_decode(void* bin, size_t* binszp, const char* b58);

//! Get a P2PKH address (`1...`) from the hash of a public key, see btc_pubkey_get_hash160().
//!
//! @param len the size of addrout, 35 bytes are enough
//! @return false if the buffer is too small
LIBBTC_API bool btc_p2pkh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char* addrout, int len);
//! Get a P2SH address (`3...`) from the hash of a redeem script, see btc_script_get_scripthash().
//!
//! @param len the size of addrout, 36 bytes are enough
//! @return false if the buffer is too small
LIBBTC_API bool btc_p2sh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char* addrout, int len);
//! Get a P2WPKH address (`bc1q...`) from the hash of a compressed public key, see btc_pubkey_get_hash160().
//!
//! @param addrout needs BTC_ADDRESS_MAX_SIZE bytes. The size isn't checked
LIBBTC_API bool btc_p2wpkh_addr_from_hash160(const uint160 hashin, const btc_chainparams* chain, char* addrout);
//! Get a Taproot address (`bc1p...`) from an output key.
//!
//! @param output_key the tweaked key (32 bytes), see btc_taproot_tweak_pubkey(). It isn't checked: nobody can spend from
//!   the address of an invalid key
//! @param addrout needs BTC_ADDRESS_MAX_SIZE bytes. The size isn't checked
LIBBTC_API bool btc_p2tr_addr_from_output_key(const uint8_t* output_key, const btc_chainparams* chain, char* addrout);

LIBBTC_END_DECL

#endif // __LIBBTC_BASE58_H__
