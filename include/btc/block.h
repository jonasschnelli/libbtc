/*

 The MIT License (MIT)

 Copyright (c) 2016 Thomas Kerin
 Copyright (c) 2016 libbtc developers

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
//! @ingroup blocks
//! The header of a block. Complete blocks are in `libbtc_net`, see netblock.h.

#ifndef __LIBBTC_BLOCK_H__
#define __LIBBTC_BLOCK_H__

#include "btc.h"
#include "buffer.h"
#include "cstr.h"
#include "hash.h"

LIBBTC_BEGIN_DECL

//! The 80 bytes at the beginning of each block.
//!
//! The hashes have the byte order of the protocol. The usual text of a hash is reversed, see btc_txid_to_hex().
typedef struct btc_block_header_ {
    int32_t version;     //!< also has flags for new rules (BIP9)
    uint256 prev_block;  //!< the hash of the block before
    uint256 merkle_root; //!< commits to all transactions
    uint32_t timestamp;  //!< seconds since 1970. It can be wrong by up to 2 hours
    uint32_t bits;       //!< the target of the proof of work in the compact format
    uint32_t nonce;      //!< changed by miners to find a valid hash
} btc_block_header;

//! Get a header that contains only zeros, to be freed with btc_block_header_free().
LIBBTC_API btc_block_header* btc_block_header_new(void);
//! Free a header. `NULL` is allowed.
LIBBTC_API void btc_block_header_free(btc_block_header* header);
//! Read a header, and move buf behind it. It checks nothing, not even the proof of work.
//!
//! @return 1, or 0 if there are fewer than 80 bytes. Then the header is only partly filled
LIBBTC_API int btc_block_header_deserialize(btc_block_header* header, struct const_buffer* buf);
//! Append the 80 bytes of a header.
LIBBTC_API void btc_block_header_serialize(cstring* s, const btc_block_header* header);
//! Copy everything.
LIBBTC_API void btc_block_header_copy(btc_block_header* dest, const btc_block_header* src);
//! Get the hash of the block.
//!
//! @return always true
LIBBTC_API bool btc_block_header_hash(const btc_block_header* header, uint256 hash);

LIBBTC_END_DECL

#endif // __LIBBTC_BLOCK_H__
