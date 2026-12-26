/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* The shortest useful program: the first address of an account. It only needs the public key of the account, so it can't
   spend anything. The key is the one of the examples in BIP84 */

/* [program] */
#include <btc/address.h>
#include <btc/bip32.h>
#include <btc/chainparams.h>
#include <btc/ecc.h>
#include <btc/error.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char* xpub = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
    btc_hdnode account, child;
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_pubkey pubkey = {.compressed = true};

    if (!btc_ecc_start()) {
        fprintf(stderr, "no random numbers\n");
        return 1;
    }
    btc_error error = BTC_ERR_INVALID_DATA;
    if (btc_hdnode_deserialize(xpub, &btc_chainparams_main, &account))
        error = btc_hdnode_derive(&account, "m/0/0", &child);
    if (!error) {
        memcpy(pubkey.pubkey, child.public_key, sizeof(child.public_key));
        error = btc_address_from_pubkey(&pubkey, BTC_ADDRESS_P2WPKH, &btc_chainparams_main, address, sizeof(address));
    }
    btc_ecc_stop();

    if (error) {
        fprintf(stderr, "%s\n", btc_error_to_str(error));
        return 1;
    }
    puts(address);
    return 0;
}
/* [program] */
