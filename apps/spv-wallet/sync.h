/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Brings a wallet up to date: gets the headers of the block chain, then downloads each block that the wallet
   doesn't know yet, and gives it to the wallet */

#ifndef LIBBTC_APP_SYNC_H
#define LIBBTC_APP_SYNC_H

#include <stdbool.h>

#include <btc/chainparams.h>
#include <btc/wallet.h>

typedef struct sync_options_ {
    const btc_chainparams* chain; /* the one of the wallet */
    const char* headers_file;
    const char* ips; /* the nodes to use, NULL: random ones */
    bool debug;      /* print the log of the network client */
} sync_options;

/* The progress and errors are printed to stderr. After an error (false), the blocks that are done stay in the wallet,
   and the next call continues there */
bool sync_wallet(btc_wallet* wallet, const sync_options* options);

/* a time in UTC as text, like 2009-01-03 18:15:05 */
void format_time(uint32_t timestamp, char* text_out, size_t size);

#endif /* LIBBTC_APP_SYNC_H */
