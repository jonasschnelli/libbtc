/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/btc.h>

#define VERSION_TEXT(x) #x
/* a second macro, because # doesn't replace the names of macros by their values */
#define VERSION_JOIN(major, minor, patch) VERSION_TEXT(major) "." VERSION_TEXT(minor) "." VERSION_TEXT(patch)

const char* btc_version(void)
{
    return VERSION_JOIN(BTC_VERSION_MAJOR, BTC_VERSION_MINOR, BTC_VERSION_PATCH);
}
