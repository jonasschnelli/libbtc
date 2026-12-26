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
//! Write and read values in the format of the Bitcoin protocol. Numbers are little endian on every computer.
//!
//! The functions with `ser_` append a value to a string. They can't report that there isn't enough memory, see
//! memory.h.
//!
//! The functions with `deser_` read a value from the beginning of buf, and move buf behind it. They return 1, or 0 if there
//! aren't enough bytes or the value isn't valid. The position of buf is undefined then, so don't continue with it.

#ifndef __LIBBTC_SERIALIZE_H__
#define __LIBBTC_SERIALIZE_H__

#include "btc.h"
#include "buffer.h"
#include "cstr.h"
#include "sha2.h"

LIBBTC_BEGIN_DECL

//! The largest length or count that deser_varlen() accepts (`MAX_SIZE` in Bitcoin Core)
#define BTC_MAX_SERIALIZED_SIZE 0x02000000

//! Append len bytes without a change.
LIBBTC_API void ser_bytes(cstring* s, const void* p, size_t len);
//! Append a number with 2 bytes.
LIBBTC_API void ser_u16(cstring* s, uint16_t v_);
//! Append a number with 4 bytes.
LIBBTC_API void ser_u32(cstring* s, uint32_t v_);
//! Append a number with 8 bytes.
LIBBTC_API void ser_u64(cstring* s, uint64_t v_);
//! Append 32 bytes without a change, for example a #uint256.
LIBBTC_API void ser_u256(cstring* s, const unsigned char* v_);
//! Append a length or count with 1, 3, 5 or 9 bytes (CompactSize).
LIBBTC_API void ser_varlen(cstring* s, uint64_t vlen);
//! Append a C string with its length in front, but not more than maxlen characters of it.
LIBBTC_API void ser_str(cstring* s, const char* s_in, size_t maxlen);
//! Append a string of bytes with its length in front. `NULL` is an empty one.
LIBBTC_API void ser_varstr(cstring* s, const cstring* s_in);

//! Append a signed number with 4 bytes.
LIBBTC_API void ser_s32(cstring* s, int32_t v_);

//! Append a signed number with 8 bytes.
LIBBTC_API void ser_s64(cstring* s, int64_t v_);

//! Skip len bytes.
LIBBTC_API int deser_skip(struct const_buffer* buf, size_t len);
//! Read len bytes.
LIBBTC_API int deser_bytes(void* po, struct const_buffer* buf, size_t len);
//! Read a number with 2 bytes.
LIBBTC_API int deser_u16(uint16_t* vo, struct const_buffer* buf);
//! Read a number with 4 bytes.
LIBBTC_API int deser_u32(uint32_t* vo, struct const_buffer* buf);
//! Read a signed number with 4 bytes.
LIBBTC_API int deser_s32(int32_t* vo, struct const_buffer* buf);
//! Read a number with 8 bytes.
LIBBTC_API int deser_u64(uint64_t* vo, struct const_buffer* buf);
//! Read 32 bytes.
LIBBTC_API int deser_u256(uint256 vo, struct const_buffer* buf);

//! Read a length or count (CompactSize).
//!
//! @param lo 0 if it fails
//! @return also 0 if it isn't the shortest form, or if it is larger than BTC_MAX_SERIALIZED_SIZE
LIBBTC_API int deser_varlen(uint32_t* lo, struct const_buffer* buf);
//! Read a string with its length in front.
//!
//! @param so a string that is too long is cut, there is always a NUL at the end
//! @param maxlen the size of so
LIBBTC_API int deser_str(char* so, struct const_buffer* buf, size_t maxlen);
//! Read a string of bytes with its length in front.
//!
//! @param so has to point to `NULL` or to an existing string, which is freed. It gets a new one, to be freed with
//!   cstr_free(), or `NULL` if it fails
LIBBTC_API int deser_varstr(cstring** so, struct const_buffer* buf);

//! Read a signed number with 8 bytes.
LIBBTC_API int deser_s64(int64_t* vo, struct const_buffer* buf);

LIBBTC_END_DECL

#endif // __LIBBTC_SERIALIZE_H__
