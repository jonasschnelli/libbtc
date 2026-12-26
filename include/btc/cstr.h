/*

 The MIT License (MIT)

 Copyright (c) 2015 BitPay, Inc.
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
//! A buffer for bytes that grows when something is appended. libbtc uses it for scripts and serialized data.
//!
//! The functions with an `int` return 1, or 0 without a change if there isn't enough memory, unless noted otherwise. No
//! parameter can be `NULL`, except for cstr_new(), cstr_free() and cstr_equal().

#ifndef __LIBBTC_CSTR_H__
#define __LIBBTC_CSTR_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! Bytes with a length. They can contain zeros.
//!
//! There is always an additional zero after the end, so str is also a valid C string. After growing, str can point
//! somewhere else.
typedef struct cstring {
    char* str;    //!< the bytes, with a NUL at the end
    size_t len;   //!< the number of bytes, without the NUL
    size_t alloc; //!< the size of the allocated memory
} cstring;

//! Create a copy of a C string, to be freed with cstr_free(). `NULL` is an empty one.
//!
//! @return `NULL` if there isn't enough memory
LIBBTC_API cstring* cstr_new(const char* init_str);
//! Create an empty string (len is 0) with memory for sz bytes, to be freed with cstr_free().
//!
//! @return `NULL` if there isn't enough memory
LIBBTC_API cstring* cstr_new_sz(size_t sz);
//! Create a copy of sz bytes, to be freed with cstr_free().
//!
//! @return `NULL` if there isn't enough memory
LIBBTC_API cstring* cstr_new_buf(const void* buf, size_t sz);
//! Create a copy of another string, to be freed with cstr_free().
//!
//! @return `NULL` if there isn't enough memory
LIBBTC_API cstring* cstr_new_cstr(const cstring* copy_str);
//! Free a string. `NULL` is allowed.
//!
//! The content isn't erased: call `btc_mem_zero(s->str, s->alloc)` before, if it is a secret. That doesn't reach copies
//! that growing left behind, so create it with cstr_new_sz() and the final size.
//!
//! @param free_buf 1 also frees the content. With 0, the caller has to take over str before, and free it with btc_free()
LIBBTC_API void cstr_free(cstring* s, int free_buf);

//! Do both have the same content?
//!
//! @return 1 if they have or if both are `NULL`, otherwise 0
LIBBTC_API int cstr_equal(const cstring* a, const cstring* b);
//! Compare two strings, to sort them. The shorter one is always the smaller one, the bytes only count if the length is
//! the same.
//!
//! @return -1, 0 or 1
LIBBTC_API int cstr_compare(const cstring* a, const cstring* b);
//! Change the length. New bytes at the end aren't initialized.
LIBBTC_API int cstr_resize(cstring* s, size_t sz);
//! Remove len bytes at the position pos.
//!
//! @return 0 (and nothing is removed) if there are fewer bytes
LIBBTC_API int cstr_erase(cstring* s, size_t pos, ssize_t len);

//! Append bytes.
//!
//! @param buf can be a part of s
LIBBTC_API int cstr_append_buf(cstring* s, const void* buf, size_t sz);
//! Append the content of another string.
LIBBTC_API int cstr_append_cstr(cstring* s, const cstring* append);

//! Append a single byte.
LIBBTC_API int cstr_append_c(cstring* s, char ch);

//! Reserve memory for a total of sz bytes. The length and the content don't change.
//!
//! @return also 0 if s is already longer
LIBBTC_API int cstr_alloc_minsize(cstring* s, size_t sz);

LIBBTC_END_DECL

#endif // __LIBBTC_CSTR_H__
