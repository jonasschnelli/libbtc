/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Sign a hash with ECDSA and with Schnorr (BIP340), and verify the signatures. For transactions, see sign_inputs.c */

#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/random.h>

#include <stdio.h>
#include <string.h>

/* [ecdsa] */
static bool sign_ecdsa(const btc_key* key, const uint256 hash)
{
    btc_pubkey pubkey;
    unsigned char signature[72];
    size_t size = sizeof(signature);
    return btc_pubkey_from_key(key, &pubkey) &&
           btc_key_sign_hash(key, hash, signature, &size) &&
           btc_pubkey_verify_sig(&pubkey, hash, signature, size);
}
/* [ecdsa] */

/* [schnorr] */
static bool sign_schnorr(const btc_key* key, const uint256 hash)
{
    uint8_t pubkey[32]; /* only the X coordinate */
    uint8_t random[32];
    uint8_t signature[64];
    return btc_ecc_get_xonly_pubkey(key->privkey, pubkey, NULL) &&
           btc_random_bytes(random, sizeof(random), 0) &&
           btc_ecc_schnorr_sign(key->privkey, hash, random, signature) &&
           btc_ecc_schnorr_verify(pubkey, hash, signature);
}
/* [schnorr] */

int main(void)
{
    static const char* message = "Chancellor on brink of second bailout for banks";
    btc_key key;
    uint256 hash;
    if (!btc_ecc_start() || !btc_privkey_gen(&key))
        return 1;

    /* a tag of the application, so that nobody can use the signature for something else */
    btc_tagged_hash("libbtc/example", (const unsigned char*)message, strlen(message), hash);
    const bool ecdsa = sign_ecdsa(&key, hash);
    const bool schnorr = sign_schnorr(&key, hash);
    printf("ECDSA: %s\nSchnorr: %s\n", ecdsa ? "valid" : "failed", schnorr ? "valid" : "failed");

    btc_privkey_cleanse(&key);
    btc_ecc_stop();
    return ecdsa && schnorr ? 0 : 1;
}
