/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef __LIBBTC_RANDOM_INTERNAL_H__
#define __LIBBTC_RANDOM_INTERNAL_H__

#include "internal.h"

/* Reads random bytes from a device like /dev/urandom, doesn't exist on Windows. Returns false and
   erases buf if it can't read all of them, or if path isn't a character device. */
LIBBTC_TEST_API bool btc_random_read_device(const char* path, uint8_t* buf, size_t len);

#endif // __LIBBTC_RANDOM_INTERNAL_H__
