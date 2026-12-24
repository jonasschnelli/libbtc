/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The addresses of Bitcoin Core in test_core_key_io and test_core_addresses are the main test
   of btc_address_to_script and btc_address_from_script */

#include <btc/address.h>
#include <btc/script.h>
#include <btc/utils.h>

#include "utest.h"

/* the public key of the private key 1 */
static const char* pubkey_hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
static const char* pubkey_hex_uncompressed =
    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

static btc_pubkey pubkey_from_hex(const char* hex)
{
    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    pubkey.compressed = strlen(hex) == 2 * BTC_ECKEY_COMPRESSED_LENGTH;
    memcpy(pubkey.pubkey, utils_hex_to_uint8(hex), strlen(hex) / 2);
    return pubkey;
}

void test_address_from_pubkey(void)
{
    /* the P2WPKH address is in BIP173. For the P2TR one, see test_taproot_address */
    static const struct {
        btc_address_type type;
        const btc_chainparams* chain;
        const char* address;
    } tests[] = {
        {BTC_ADDRESS_P2PKH, &btc_chainparams_main, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"},
        {BTC_ADDRESS_P2SH_P2WPKH, &btc_chainparams_main, "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN"},
        {BTC_ADDRESS_P2WPKH, &btc_chainparams_main, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"},
        {BTC_ADDRESS_P2TR, &btc_chainparams_main, "bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9"},
        {BTC_ADDRESS_P2PKH, &btc_chainparams_test, "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"},
        {BTC_ADDRESS_P2WPKH, &btc_chainparams_test, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"}};
    const btc_pubkey pubkey = pubkey_from_hex(pubkey_hex);
    const btc_pubkey uncompressed = pubkey_from_hex(pubkey_hex_uncompressed);
    char address[BTC_ADDRESS_MAX_SIZE], address2[BTC_ADDRESS_MAX_SIZE];
    cstring* script = cstr_new_sz(0);

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        u_assert_int_eq(btc_address_from_pubkey(&pubkey, tests[i].type, tests[i].chain, address, sizeof(address)), BTC_OK);
        u_assert_str_eq(address, tests[i].address);
        u_assert_int_eq(btc_address_to_script(address, tests[i].chain, script), BTC_OK);
        u_assert_int_eq(btc_address_from_script(script, tests[i].chain, address2, sizeof(address2)), BTC_OK);
        u_assert_str_eq(address2, address);
        cstring* script2 = cstr_new("old content");
        u_assert_int_eq(btc_address_script_from_pubkey(&pubkey, tests[i].type, script2), BTC_OK);
        u_assert_int_eq(cstr_equal(script, script2), true);
        cstr_free(script2, true);

        /* the smallest buffer, and one byte less */
        const size_t size = strlen(address) + 1;
        u_assert_int_eq(btc_address_from_pubkey(&pubkey, tests[i].type, tests[i].chain, address2, size), BTC_OK);
        u_assert_str_eq(address2, address);
        u_assert_int_eq(btc_address_from_pubkey(&pubkey, tests[i].type, tests[i].chain, address2, size - 1), BTC_ERR_BUFFER_TOO_SMALL);
        u_assert_str_eq(address2, "");
        u_assert_int_eq(btc_address_from_script(script, tests[i].chain, address2, size), BTC_OK);
        u_assert_int_eq(btc_address_from_script(script, tests[i].chain, address2, size - 1), BTC_ERR_BUFFER_TOO_SMALL);
        u_assert_str_eq(address2, "");
    }
    cstr_free(script, true);

    /* SegWit is only for compressed keys */
    u_assert_int_eq(btc_address_from_pubkey(&uncompressed, BTC_ADDRESS_P2PKH, &btc_chainparams_main, address, sizeof(address)), BTC_OK);
    u_assert_str_eq(address, "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm");
    for (int type = BTC_ADDRESS_P2SH_P2WPKH; type <= BTC_ADDRESS_P2TR; type++) {
        u_assert_int_eq(btc_address_from_pubkey(&uncompressed, (btc_address_type)type, &btc_chainparams_main, address, sizeof(address)), BTC_ERR_INVALID_KEY);
        u_assert_str_eq(address, "");
    }

    /* zeroed, or not on the curve: nobody could spend from these addresses */
    btc_pubkey invalid[2] = {pubkey, pubkey};
    btc_pubkey_init(&invalid[0]);
    memset(invalid[1].pubkey + 1, 0xff, 32);
    for (int i = 0; i < 2; i++) {
        for (int type = BTC_ADDRESS_P2PKH; type <= BTC_ADDRESS_P2TR; type++) {
            strcpy(address, "x");
            u_assert_int_eq(btc_address_from_pubkey(&invalid[i], (btc_address_type)type, &btc_chainparams_main, address, sizeof(address)), BTC_ERR_INVALID_KEY);
            u_assert_str_eq(address, "");
            cstring* no_script = cstr_new("old content");
            u_assert_int_eq(btc_address_script_from_pubkey(&invalid[i], (btc_address_type)type, no_script), BTC_ERR_INVALID_KEY);
            u_assert_int_eq(no_script->len, 0);
            cstr_free(no_script, true);
        }
    }

    u_assert_int_eq(btc_address_script_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_pubkey(&pubkey, (btc_address_type)(BTC_ADDRESS_P2TR + 1), &btc_chainparams_main, address, sizeof(address)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_pubkey(NULL, BTC_ADDRESS_P2PKH, &btc_chainparams_main, address, sizeof(address)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, NULL, address, sizeof(address)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, &btc_chainparams_main, NULL, 0), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2PKH, &btc_chainparams_main, address, 0), BTC_ERR_INVALID_ARGUMENT);
}

void test_address_scripts(void)
{
    /* scripts without an address */
    static const char* no_address[] = {
        "",
        "6a0474657374", /* OP_RETURN */
        "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac", /* public key */
        "51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae", /* 1 of 1 */
        "0015751e76e8199196d454941c45d1b3a323f1433bd6aa", /* version 0 with 21 bytes */
        "a94c14bcfeb728b584253d5f3f70bcb780e9ef218a68f487", /* like P2SH, but with OP_PUSHDATA1 */
        "76a914751e76e8199196d454941c45d1b3a323f1433bd688"};
    static const struct {
        const char* address;
        btc_error main, test, regtest;
    } networks[] = {
        {"1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", BTC_OK, BTC_ERR_WRONG_NETWORK, BTC_ERR_WRONG_NETWORK},
        {"3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN", BTC_OK, BTC_ERR_WRONG_NETWORK, BTC_ERR_WRONG_NETWORK},
        {"mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r", BTC_ERR_WRONG_NETWORK, BTC_OK, BTC_OK},
        {"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", BTC_OK, BTC_ERR_WRONG_NETWORK, BTC_ERR_WRONG_NETWORK},
        {"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", BTC_ERR_WRONG_NETWORK, BTC_OK, BTC_ERR_WRONG_NETWORK},
        {"bcrt1pfeesnyr2tx", BTC_ERR_WRONG_NETWORK, BTC_ERR_WRONG_NETWORK, BTC_OK},
        {"1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMh", BTC_ERR_INVALID_ADDRESS, BTC_ERR_INVALID_ADDRESS, BTC_ERR_INVALID_ADDRESS},
        {"", BTC_ERR_INVALID_ADDRESS, BTC_ERR_INVALID_ADDRESS, BTC_ERR_INVALID_ADDRESS},
        /* a private key has another version */
        {"KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn", BTC_ERR_INVALID_ADDRESS, BTC_ERR_INVALID_ADDRESS, BTC_ERR_INVALID_ADDRESS}};
    char address[BTC_ADDRESS_MAX_SIZE];
    cstring* script = cstr_new_sz(0);

    for (size_t i = 0; i < sizeof(no_address) / sizeof(no_address[0]); i++) {
        const size_t len = strlen(no_address[i]) / 2;
        cstr_resize(script, 0);
        cstr_append_buf(script, utils_hex_to_uint8(no_address[i]), len);
        strcpy(address, "x");
        u_assert_int_eq(btc_address_from_script(script, &btc_chainparams_main, address, sizeof(address)), BTC_ERR_UNSUPPORTED_SCRIPT);
        u_assert_str_eq(address, "");
    }

    for (size_t i = 0; i < sizeof(networks) / sizeof(networks[0]); i++) {
        const btc_error main = btc_address_to_script(networks[i].address, &btc_chainparams_main, script);
        u_assert_int_eq(main, networks[i].main);
        u_assert_int_eq(script->len > 0, main == BTC_OK);
        const btc_error test = btc_address_to_script(networks[i].address, &btc_chainparams_test, script);
        u_assert_int_eq(test, networks[i].test);
        u_assert_int_eq(script->len > 0, test == BTC_OK);
        const btc_error regtest = btc_address_to_script(networks[i].address, &btc_chainparams_regtest, script);
        u_assert_int_eq(regtest, networks[i].regtest);
        u_assert_int_eq(script->len > 0, regtest == BTC_OK);
    }

    cstr_append_c(script, 'x');
    u_assert_int_eq(btc_address_to_script(NULL, &btc_chainparams_main, script), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(script->len, 0);
    u_assert_int_eq(btc_address_to_script(networks[0].address, NULL, script), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_to_script(networks[0].address, &btc_chainparams_main, NULL), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_script(NULL, &btc_chainparams_main, address, sizeof(address)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_script(script, NULL, address, sizeof(address)), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_script(script, &btc_chainparams_main, NULL, 10), BTC_ERR_INVALID_ARGUMENT);
    u_assert_int_eq(btc_address_from_script(script, &btc_chainparams_main, address, 0), BTC_ERR_INVALID_ARGUMENT);
    cstr_free(script, true);
}

/* the same results as the older functions, which have one name per type */
/* from the text of a private key to the addresses */
void test_address_private_key(void)
{
    static const struct {
        const char* pubkey;
        const char* addresses[4];
    } tests[] = {
        {"02fcba7ecf41bc7e1be4ee122d9d22e3333671eb0a3a87b5cdf099d59874e1940f",
         {"1Nro9WkpaKm9axmcfPVp79dAJU1Gx7VmMZ", "3Jb8Sd36aKa4G5SeVwwFderVskb3tCbmY6", "bc1qalzchqutx9f3wjln69nhkusnx5aymn8a7dl97t",
          "bc1pe5azhzynljfqvxdjx32988jqdmt3va6k5lzfejasewrlat5hewtsn3f7aa"}},
        /* the first internal key of BIP86 */
        {"03cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
         {NULL, NULL, NULL, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"}}};
    btc_key key;
    btc_pubkey pubkey;
    char hex[2 * BTC_ECKEY_COMPRESSED_LENGTH + 1], address[BTC_ADDRESS_MAX_SIZE];
    size_t size = sizeof(hex);
    u_assert_int_eq(btc_privkey_decode_wif("KxDQjJwvLdNNGhsipGgmceWaPjRndZuaQB9B2tgdHsw5sQ8Rtqje", &btc_chainparams_main, &key), true);
    btc_pubkey_init(&pubkey);
    u_assert_int_eq(btc_pubkey_from_key(&key, &pubkey), true);
    u_assert_int_eq(btc_pubkey_get_hex(&pubkey, hex, &size), true);
    u_assert_str_eq(hex, tests[0].pubkey);
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        pubkey = pubkey_from_hex(tests[i].pubkey);
        for (int type = BTC_ADDRESS_P2PKH; type <= BTC_ADDRESS_P2TR; type++) {
            u_assert_int_eq(btc_address_from_pubkey(&pubkey, (btc_address_type)type, &btc_chainparams_main, address, sizeof(address)), BTC_OK);
            if (tests[i].addresses[type])
                u_assert_str_eq(address, tests[i].addresses[type]);
        }
    }
}

void test_address_random_keys(void)
{
    static bool (*const functions[])(const btc_pubkey*, const btc_chainparams*, char*) = {btc_pubkey_getaddr_p2pkh, btc_pubkey_getaddr_p2sh_p2wpkh, btc_pubkey_getaddr_p2wpkh, btc_pubkey_getaddr_p2tr};
    static const btc_chainparams* const chains[] = {&btc_chainparams_main, &btc_chainparams_test, &btc_chainparams_regtest};
    char address[BTC_ADDRESS_MAX_SIZE], address2[BTC_ADDRESS_MAX_SIZE];
    for (int i = 0; i < 50; i++) {
        btc_key key;
        btc_pubkey pubkey;
        u_assert_int_eq(btc_privkey_gen(&key) && btc_pubkey_from_key(&key, &pubkey), true);
        for (int type = 0; type < 4; type++) {
            u_assert_int_eq(functions[type](&pubkey, chains[i % 3], address), true);
            u_assert_int_eq(btc_address_from_pubkey(&pubkey, (btc_address_type)type, chains[i % 3], address2, sizeof(address2)), BTC_OK);
            u_assert_str_eq(address2, address);
        }
    }
}
