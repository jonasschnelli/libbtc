/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/random.h>
#include <btc/utils.h>

#include "../src/random_internal.h"
#include "utest.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void test_random_init_cb(void)
{
}

bool test_random_bytes_cb(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)(update_seed);
    for (uint32_t i = 0; i < len; i++) {
        buf[i] = 0;
    }
    return false;
}

void test_random(void)
{
    unsigned char r_buf[32];
    memset(r_buf, 0, 32);
    btc_random_init();
    u_assert_int_eq(btc_random_bytes(r_buf, 32, 0), true);

    btc_rnd_mapper mymapper = {test_random_init_cb, test_random_bytes_cb};
    btc_rnd_set_mapper(mymapper);

    u_assert_int_eq(btc_random_bytes(r_buf, 32, 0), false);

    for (uint8_t i = 0; i < 32; i++) {
        u_assert_int_eq(r_buf[i], 0);
    }

    // switch back to the default random callback mapper
    btc_rnd_set_mapper_default();
}

void test_random_source(void)
{
    /* more than getentropy returns at once (256 bytes), and nothing after the end is written */
    uint8_t buf[1000 + 8];
    const uint8_t zeros[sizeof(buf)] = {0};
    static const uint32_t sizes[] = {0, 1, 32, 255, 256, 257, 512, 1000};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        memset(buf, 0, sizeof(buf));
        u_assert_int_eq(btc_random_bytes(buf, sizes[i], 0), true);
        u_assert_mem_eq(buf + sizes[i], zeros, sizeof(buf) - sizes[i]);
        /* each part has changed. Wrong with a probability of 2^-128 */
        for (size_t j = 0; j + 16 <= sizes[i]; j += 16)
            u_assert_int_eq(memcmp(buf + j, zeros, 16) != 0, true);
    }

#ifndef _WIN32
    memset(buf, 0, sizeof(buf));
    u_assert_int_eq(btc_random_read_device("/dev/urandom", buf, 1000), true);
    u_assert_int_eq(memcmp(buf, zeros, 32) != 0 && memcmp(buf + 968, zeros, 32) != 0, true);
    u_assert_mem_eq(buf + 1000, zeros, 8);

    /* a normal file, a directory, a missing file and an empty device never count as random */
    const char* const file = "random_tests.tmp";
    FILE* f = fopen(file, "wb");
    assert(f != NULL);
    memset(buf, 0x55, sizeof(buf));
    u_assert_int_eq(fwrite(buf, 1, sizeof(buf), f), sizeof(buf));
    fclose(f);
    const char* const wrong[] = {file, ".", "random_tests.missing", "/dev/null"};
    for (size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
        memset(buf, 1, sizeof(buf));
        u_assert_int_eq(btc_random_read_device(wrong[i], buf, 32), false);
        u_assert_mem_eq(buf, zeros, 32);
        u_assert_int_eq(buf[32], 1);
    }
    remove(file);
#endif
}
