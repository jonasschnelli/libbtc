/*

 The MIT License (MIT)

 Copyright (c) 2018 Jonas Schnelli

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
//! RIPEMD160. Bitcoin only uses it together with SHA256.

#ifndef __LIBBTC_RIPEMD160_H__
#define __LIBBTC_RIPEMD160_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! Get the RIPEMD160 of a message.
//!
//! For the hash in an address, use btc_pubkey_get_hash160() or btc_script_get_scripthash().
//!
//! @param hash needs 20 bytes
LIBBTC_API void btc_ripemd160(const uint8_t* msg, size_t msg_len, uint8_t* hash);

LIBBTC_END_DECL

#endif // END __LIBBTC_RIPEMD160_H__
