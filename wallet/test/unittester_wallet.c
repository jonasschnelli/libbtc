/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The unit tests of btc_wallet, unittester.c has those of the core */

#include <stdio.h>
#include <stdlib.h>

#include <btc/ecc.h>

#include "utest.h"

extern void test_wallet(void);
extern void test_wallet_file_version(void);
extern void test_wallet_read_varlen(void);
extern void test_wallet_tree_destroy(void);

int U_TESTS_RUN = 0;
int U_TESTS_FAIL = 0;

int main(void)
{
    if (!btc_ecc_start()) {
        fprintf(stderr, "starting the ECC context failed\n");
        return EXIT_FAILURE;
    }

    // u_run_test(test_wallet);
    u_run_test(test_wallet_file_version);
    u_run_test(test_wallet_read_varlen);
    u_run_test(test_wallet_tree_destroy);

    btc_ecc_stop();
    return U_TESTS_FAIL;
}
