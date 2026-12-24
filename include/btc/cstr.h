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

#ifndef __LIBBTC_CSTR_H__
#define __LIBBTC_CSTR_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

/* A buffer for bytes that grows when something is appended. The bytes can contain zeros. There is always an
   additional one after the end, so str is also a valid C string. After growing, str can point somewhere else.

   The functions return 1, or 0 without a change if there isn't enough memory, unless noted otherwise. No
   parameter can be NULL, except for cstr_new, cstr_free and cstr_equal. */
typedef struct cstring {
    char* str;    /* string data, incl. NUL */
    size_t len;   /* length of string, not including NUL */
    size_t alloc; /* total allocated buffer length */
} cstring;

//! These four return a new object that has to be freed with cstr_free, or NULL without memory.
//! A copy of a C string, NULL is an empty one
LIBBTC_API cstring* cstr_new(const char* init_str);
//! an empty one (len is 0) with memory for sz bytes
LIBBTC_API cstring* cstr_new_sz(size_t sz);
//! a copy of sz bytes
LIBBTC_API cstring* cstr_new_buf(const void* buf, size_t sz);
//! a copy of another one
LIBBTC_API cstring* cstr_new_cstr(const cstring* copy_str);
//! frees the object, and its content if free_buf isn't 0. Otherwise the caller has to free str with btc_free.
//! The content isn't erased: call btc_mem_zero(s->str, s->alloc) before, if it is a secret. That doesn't reach
//! copies that growing left behind, so create it with cstr_new_sz and the final size
LIBBTC_API void cstr_free(cstring* s, int free_buf);

//! 1 if the content is the same or if both are NULL, otherwise 0
LIBBTC_API int cstr_equal(const cstring* a, const cstring* b);
//! -1, 0 or 1. The shorter one is always the smaller one, the bytes only count if the length is the same
LIBBTC_API int cstr_compare(const cstring* a, const cstring* b);
//! sets len. New bytes at the end aren't initialized
LIBBTC_API int cstr_resize(cstring* s, size_t sz);
//! removes len bytes at the position pos. 0 if there are fewer
LIBBTC_API int cstr_erase(cstring* s, size_t pos, ssize_t len);

//! buf can be a part of s
LIBBTC_API int cstr_append_buf(cstring* s, const void* buf, size_t sz);
LIBBTC_API int cstr_append_cstr(cstring* s, const cstring* append);

//! appends a single byte
LIBBTC_API int cstr_append_c(cstring* s, char ch);

//! reserves memory for a total of sz bytes without changing len. 0 if s is already longer
LIBBTC_API int cstr_alloc_minsize(cstring* s, size_t sz);

LIBBTC_END_DECL

#endif // __LIBBTC_CSTR_H__
