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

extern void test_wallet_create(void);
extern void test_wallet_open(void);
extern void test_wallet_file_mode(void);
extern void test_wallet_password(void);
extern void test_wallet_invalid_password(void);
extern void test_wallet_salt(void);
extern void test_wallet_test_of_new_key(void);
extern void test_wallet_damaged_secret(void);
extern void test_wallet_locked(void);
extern void test_wallet_damaged_file(void);
extern void test_wallet_damaged_content(void);
extern void test_wallet_addresses(void);
extern void test_wallet_find_address(void);
extern void test_wallet_receive_and_spend(void);
extern void test_wallet_coinbase(void);
extern void test_wallet_block_order(void);
extern void test_wallet_flush(void);
extern void test_wallet_lookup_window(void);
extern void test_wallet_invalid_blocks(void);
extern void test_wallet_reorg(void);
extern void test_wallet_reorg_everything(void);
extern void test_wallet_forget_blocks(void);
extern void test_wallet_arguments(void);
extern void test_wallet_no_leaks(void);
extern void test_wallet_random(void);

int U_TESTS_RUN = 0;
int U_TESTS_FAIL = 0;

int main(void)
{
    if (!btc_ecc_start()) {
        fprintf(stderr, "starting the ECC context failed\n");
        return EXIT_FAILURE;
    }

    u_run_test(test_wallet_create);
    u_run_test(test_wallet_open);
    u_run_test(test_wallet_file_mode);
    u_run_test(test_wallet_password);
    u_run_test(test_wallet_invalid_password);
    u_run_test(test_wallet_salt);
    u_run_test(test_wallet_test_of_new_key);
    u_run_test(test_wallet_damaged_secret);
    u_run_test(test_wallet_locked);
    u_run_test(test_wallet_damaged_file);
    u_run_test(test_wallet_damaged_content);
    u_run_test(test_wallet_addresses);
    u_run_test(test_wallet_find_address);
    u_run_test(test_wallet_receive_and_spend);
    u_run_test(test_wallet_coinbase);
    u_run_test(test_wallet_block_order);
    u_run_test(test_wallet_flush);
    u_run_test(test_wallet_lookup_window);
    u_run_test(test_wallet_invalid_blocks);
    u_run_test(test_wallet_reorg);
    u_run_test(test_wallet_reorg_everything);
    u_run_test(test_wallet_forget_blocks);
    u_run_test(test_wallet_arguments);
    u_run_test(test_wallet_no_leaks);
    u_run_test(test_wallet_random);

    btc_ecc_stop();
    return U_TESTS_FAIL;
}
