/*

 The MIT License (MIT)

 Copyright (c) 2015 Douglas J. Bakkum
 Copyright (c) 2015 Jonas Schnelli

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

//! @file
//! @ingroup primitives
//! Hexadecimal text, from and to bytes.
//!
//! For the ID of a transaction, use btc_txid_from_hex() and btc_txid_to_hex(), because its bytes are in reverse order.

#ifndef __LIBBTC_UTILS_H__
#define __LIBBTC_UTILS_H__

#include "btc.h"
#include "cstr.h"
#include "memory.h"

//! The length of a C string, 0 for `NULL`
#define strlens(s) (s == NULL ? 0 : strlen(s))

LIBBTC_BEGIN_DECL

//! Convert hexadecimal text to bytes.
//!
//! @param out needs room for inLen / 2 bytes
//! @param inLen the number of characters
//! @param outLen gets the number of bytes. **It is 0 if the text isn't valid**: an odd length, or another character
LIBBTC_API void utils_hex_to_bin(const char* str, unsigned char* out, int inLen, int* outLen);
//! Convert bytes to hexadecimal text, with small letters.
//!
//! @param hex_out needs room for inlen * 2 + 1 characters
LIBBTC_API void utils_bin_to_hex(const unsigned char* bin_in, size_t inlen, char* hex_out);
//! Reverse the order of the bytes in a hexadecimal text.
//!
//! @param len the number of characters. It does nothing if it is odd
LIBBTC_API void utils_reverse_hex(char* h, int len);
//! Read the usual text of a transaction or block hash, which has the bytes in reverse order.
//!
//! It is read like a number: spaces and `0x` in front are skipped, it ends at the first character that isn't hexadecimal,
//! and if it is shorter than 64 digits, the first ones are 0. **It never fails, so use btc_txid_from_hex() for text from
//! users.**
//!
//! @param out needs 32 bytes
LIBBTC_API void utils_uint256_sethex(const char* psz, uint8_t* out);

LIBBTC_END_DECL

#endif // __LIBBTC_UTILS_H__
