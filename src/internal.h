/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* For functions that are not part of the public interface, but have their own unit tests */

#ifndef __LIBBTC_INTERNAL_H__
#define __LIBBTC_INTERNAL_H__

#include <btc/btc.h>

/* a shared library only exports them if the tests are built too */
#ifdef USE_TESTS
#define LIBBTC_TEST_API LIBBTC_API
#else
#define LIBBTC_TEST_API
#endif

#endif // __LIBBTC_INTERNAL_H__
