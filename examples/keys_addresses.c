/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Keys and addresses: from a private key to its public key and all types of addresses, and from an address to the script of
   an output */

#include <btc/address.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/error.h>
#include <btc/utils.h>

#include <stdio.h>

/* everybody knows this key, it is the number 1. Never use it for real bitcoins */
static const char* EXAMPLE_KEY = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

/* [new_key] */
/* A new key. Whoever knows its text can spend everything, so an application shouldn't print it without a reason */
static bool new_key(char* wif, size_t wif_size)
{
    btc_key key;
    bool ok = btc_privkey_gen(&key) &&
              btc_privkey_encode_wif(&key, &btc_chainparams_main, wif, &wif_size);
    btc_privkey_cleanse(&key);
    return ok;
}
/* [new_key] */

/* [addresses] */
/* All addresses of one key */
static bool print_addresses(const char* wif)
{
    static const btc_address_type types[] = {BTC_ADDRESS_P2PKH, BTC_ADDRESS_P2SH_P2WPKH, BTC_ADDRESS_P2WPKH, BTC_ADDRESS_P2TR};
    btc_key key;
    btc_pubkey pubkey;
    char address[BTC_ADDRESS_MAX_SIZE];

    bool ok = btc_privkey_decode_wif(wif, &btc_chainparams_main, &key) && btc_pubkey_from_key(&key, &pubkey);
    btc_privkey_cleanse(&key); /* the public key is enough from here on */

    for (size_t i = 0; ok && i < sizeof(types) / sizeof(types[0]); i++) {
        ok = btc_address_from_pubkey(&pubkey, types[i], &btc_chainparams_main, address, sizeof(address)) == BTC_OK;
        if (ok)
            printf("%s\n", address);
    }
    return ok;
}
/* [addresses] */

/* [check_address] */
/* Check an address, for example one that a user has typed. The script is what an output needs to pay to it */
static btc_error check_address(const char* address)
{
    cstring* script = cstr_new_sz(64);
    btc_error error = btc_address_to_script(address, &btc_chainparams_main, script);
    if (!error) {
        char hex[2 * 64 + 1];
        utils_bin_to_hex((const unsigned char*)script->str, script->len, hex); /* 42 bytes at most */
        printf("%s: valid, the script is %s\n", address, hex);
    } else {
        printf("%s: %s\n", address, btc_error_to_str(error));
    }
    cstr_free(script, true);
    return error;
}
/* [check_address] */

int main(void)
{
    char wif[64];
    bool ok = btc_ecc_start() && new_key(wif, sizeof(wif));
    btc_mem_zero(wif, sizeof(wif));

    ok = ok && print_addresses(EXAMPLE_KEY) &&
         check_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") == BTC_OK &&
         check_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5") == BTC_ERR_INVALID_ADDRESS &&
         check_address("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx") == BTC_ERR_WRONG_NETWORK;
    btc_ecc_stop();
    return ok ? 0 : 1;
}
