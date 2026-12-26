/*

 The MIT License (MIT)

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
//! A list of pointers that grows when something is added.

#ifndef __LIBBTC_VECTOR_H__
#define __LIBBTC_VECTOR_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! A list of pointers. With elem_free_f, it owns the elements, and frees them when they are removed.
typedef struct vector {
    void** data;  //!< the elements. `NULL` if no memory is allocated yet
    size_t len;   //!< the number of elements
    size_t alloc; //!< the number of elements that fit into the allocated memory

    void (*elem_free_f)(void*); //!< called for each removed element that isn't `NULL`. `NULL` does nothing
} vector;

//! Create a list, to be freed with vector_free().
//!
//! @param res reserves memory for this number of elements. With 0, the first element allocates it
//! @param free_f frees an element, for example btc_free(). `NULL` if the list doesn't own its elements
//! @return `NULL` if there isn't enough memory
LIBBTC_API vector* vector_new(size_t res, void (*free_f)(void*));
//! Free a list. `NULL` is allowed.
//!
//! @param free_array true also removes all elements. With false, the caller has to take over data before, and free it with
//!   btc_free()
LIBBTC_API void vector_free(vector* vec, bool free_array);

//! Append an element.
//!
//! @return false if there isn't enough memory. Then the caller still owns the element
LIBBTC_API bool vector_add(vector* vec, void* data);
//! Remove the first element with this address.
//!
//! @return false if there is none
LIBBTC_API bool vector_remove(vector* vec, void* data);
//! Remove the element at a position. The ones behind it move forward. Does nothing if it doesn't exist.
LIBBTC_API void vector_remove_idx(vector* vec, size_t idx);
//! Remove len elements from a position on. The ones behind them move forward. Does nothing if not all of them exist.
LIBBTC_API void vector_remove_range(vector* vec, size_t idx, size_t len);
//! Remove the elements at the end, or reserve memory for more.
//!
//! @param newsz the new number of elements if it is less than now. Otherwise the length does **not** change, use
//!   vector_add() to append elements
//! @return false if there isn't enough memory
LIBBTC_API bool vector_resize(vector* vec, size_t newsz);

//! Get the position of the first element with this address, or -1 if there is none.
LIBBTC_API ssize_t vector_find(const vector* vec, const void* data);

//! The element at a position, a `void*`. The position isn't checked, it has to be less than len
#define vector_idx(vec, idx) ((vec)->data[(idx)])

LIBBTC_END_DECL

#endif // __LIBBTC_VECTOR_H__
