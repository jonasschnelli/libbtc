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

#ifndef __LIBBTC_BTC_H__
#define __LIBBTC_BTC_H__

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The version of these headers. CMakeLists.txt reads it from here. Before 1.0, a new minor version can break
   the API and the ABI */
#define BTC_VERSION_MAJOR 0
#define BTC_VERSION_MINOR 1
#define BTC_VERSION_PATCH 0

#ifdef __cplusplus
#define LIBBTC_BEGIN_DECL extern "C" {
#define LIBBTC_END_DECL }
#else
#define LIBBTC_BEGIN_DECL /* empty */
#define LIBBTC_END_DECL /* empty */
#endif

/* Marks what a shared library exports. On Windows, a program that uses the DLL needs LIBBTC_SHARED,
   CMake and pkg-config add it. A static library must not have any of the attributes there */
#ifndef LIBBTC_API
#if defined(_WIN32)
#if !defined(LIBBTC_SHARED)
#define LIBBTC_API
#elif defined(LIBBTC_BUILD)
#define LIBBTC_API __declspec(dllexport)
#else
#define LIBBTC_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) && defined(LIBBTC_BUILD)
#define LIBBTC_API __attribute__((visibility("default")))
#else
#define LIBBTC_API
#endif
#endif

/* ssize_t is part of POSIX and not of C, so <stdlib.h> doesn't always define it */
#if defined(_MSC_VER)
#include <BaseTsd.h>
typedef SSIZE_T ssize_t;
#else
#include <sys/types.h>
#endif

#define BTC_ECKEY_UNCOMPRESSED_LENGTH 65
#define BTC_ECKEY_COMPRESSED_LENGTH 33
#define BTC_ECKEY_PKEY_LENGTH 32
#define BTC_HASH_LENGTH 32

LIBBTC_BEGIN_DECL

typedef uint8_t uint256[32];
typedef uint8_t uint160[20];

//! the version of the library that is linked, for example "0.1.0". With a shared library, it can be another one
//! than that of the headers
LIBBTC_API const char* btc_version(void);

LIBBTC_END_DECL

#endif // __LIBBTC_BTC_H__
