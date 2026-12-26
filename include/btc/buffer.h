/*

 The MIT License (MIT)

 Copyright (c) 2012 exMULTI, Inc.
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
//! A pointer with a length. The functions of serialize.h read from a #const_buffer. To append data, use cstr.h.

#ifndef __LIBBTC_BUFFER_H__
#define __LIBBTC_BUFFER_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! Data with a length.
struct buffer {
    void* p;    //!< the data
    size_t len; //!< its size in bytes
};

//! Data with a length that can't be changed. It never owns the data.
struct const_buffer {
    const void* p; //!< the data. The `deser_` functions move it forward
    size_t len;    //!< the number of bytes from p on
};

//! Do two buffers have the same content? Both parameters are pointers to a #buffer or #const_buffer.
//!
//! @return 1 if they have, otherwise 0
LIBBTC_API int buffer_equal(const void* a, const void* b);
//! Free a buffer of buffer_copy() and its data. `NULL` is allowed.
LIBBTC_API void buffer_free(void* struct_buffer);
//! Copy data to a new buffer, to be freed with buffer_free().
//!
//! @return `NULL` if there isn't enough memory
LIBBTC_API struct buffer* buffer_copy(const void* data, size_t data_len);

LIBBTC_END_DECL

#endif // __LIBBTC_BUFFER_H__
