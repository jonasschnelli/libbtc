/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* An HD wallet: one seed for all keys (BIP32), and addresses from the public key of an account */

#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/error.h>
#include <btc/memory.h>
#include <btc/pbkdf2.h>

#include <stdio.h>
#include <string.h>

/* the words of the examples in BIP84 and BIP86. Never use them for real bitcoins */
static const char* EXAMPLE_WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/* [seed] */
/* The master key of BIP39 words. libbtc has no list of words: it can't create them, and it can't check them. A wallet that
   doesn't need words can use btc_hdnode_generate */
static bool master_from_words(const char* words, btc_hdnode* master)
{
    static const char* salt = "mnemonic"; /* a passphrase would follow here */
    uint8_t seed[64];
    bool ok = btc_pbkdf2_hmac_sha512((const uint8_t*)words, strlen(words), (const uint8_t*)salt, strlen(salt), 2048, seed, sizeof(seed)) &&
              btc_hdnode_from_seed(seed, sizeof(seed), master);
    btc_mem_zero(seed, sizeof(seed));
    return ok;
}
/* [seed] */

/* [account] */
/* The public key of an account. The path has hardened keys (h), so this needs the private master key */
static btc_error get_account(const btc_hdnode* master, const char* path, char* xpub, int xpub_size)
{
    btc_hdnode account;
    btc_error error = btc_hdnode_derive(master, path, &account);
    if (!error && !btc_hdnode_serialize_public(&account, &btc_chainparams_main, xpub, xpub_size))
        error = BTC_ERR_BUFFER_TOO_SMALL;
    btc_mem_zero(&account, sizeof(account));
    return error;
}
/* [account] */

/* [watch_only] */
/* An address of the account, without any private key: change is 0 for receiving and 1 for change */
static btc_error get_address(const char* xpub, int change, int index, btc_address_type type, char* address, size_t address_size)
{
    btc_hdnode node;
    btc_pubkey pubkey = {.compressed = true};
    char path[32];
    if (!btc_hdnode_deserialize(xpub, &btc_chainparams_main, &node))
        return BTC_ERR_INVALID_DATA;
    snprintf(path, sizeof(path), "m/%d/%d", change, index);
    btc_error error = btc_hdnode_derive(&node, path, &node);
    if (error)
        return error;
    memcpy(pubkey.pubkey, node.public_key, sizeof(node.public_key));
    return btc_address_from_pubkey(&pubkey, type, &btc_chainparams_main, address, address_size);
}
/* [watch_only] */

static btc_error print_account(const btc_hdnode* master, const char* path, btc_address_type type)
{
    char xpub[112];
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_error error = get_account(master, path, xpub, sizeof(xpub));
    if (!error)
        printf("%s: %s\n", path, xpub);
    for (int i = 0; !error && i < 3; i++) {
        /* two addresses for receiving, and one for change */
        error = get_address(xpub, i / 2, i % 2, type, address, sizeof(address));
        if (!error)
            printf("  /%d/%d %s\n", i / 2, i % 2, address);
    }
    return error;
}

int main(void)
{
    btc_hdnode master;
    btc_error error = BTC_ERR_INVALID_KEY;
    if (btc_ecc_start() && master_from_words(EXAMPLE_WORDS, &master)) {
        error = print_account(&master, "m/84h/0h/0h", BTC_ADDRESS_P2WPKH);
        if (!error)
            error = print_account(&master, "m/86h/0h/0h", BTC_ADDRESS_P2TR);
        btc_mem_zero(&master, sizeof(master));
    }
    btc_ecc_stop();
    if (error)
        fprintf(stderr, "%s\n", btc_error_to_str(error));
    return error ? 1 : 0;
}
