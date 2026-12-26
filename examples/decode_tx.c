/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Read a transaction, and print what is in it. Without an argument, it reads the result of create_tx.c */

#include <btc/address.h>
#include <btc/chainparams.h>
#include <btc/error.h>
#include <btc/script.h>
#include <btc/tx.h>
#include <btc/vector.h>

#include <inttypes.h>
#include <stdio.h>

static const char* EXAMPLE_TX = "020000000001011f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201000000000000fdffffff0260ea000000000000160014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e24399000000000000225120da4710964f7852695de2da025290e24af6d8c281de5a0b902b7135fd9fd74d2102473044022059aea82f5f9bc5953e27535b57267a323478c3ceac423e35d7f280f01e9cd6cd02200a3ceb0c5476e857e4c2f59b8cd52497bfa874a859b040f83bade57be167663b01210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179800000000";

/* [decode] */
static btc_error print_tx(const char* hex)
{
    btc_tx* tx;
    uint256 hash;
    char txid[BTC_TXID_HEX_SIZE];
    btc_error error = btc_tx_from_hex(hex, &tx);
    if (error)
        return error;

    btc_tx_hash(tx, hash);
    btc_txid_to_hex(hash, txid, sizeof(txid));
    printf("txid %s, %u virtual bytes\n", txid, (unsigned int)btc_tx_get_vsize(tx));

    for (size_t i = 0; i < tx->vin->len; i++) {
        const btc_tx_in* in = vector_idx(tx->vin, i);
        btc_txid_to_hex(in->prevout.hash, txid, sizeof(txid));
        printf("input  %u: output %" PRIu32 " of %s\n", (unsigned int)i, in->prevout.n, txid);
    }
    for (size_t i = 0; i < tx->vout->len; i++) {
        const btc_tx_out* out = vector_idx(tx->vout, i);
        char address[BTC_ADDRESS_MAX_SIZE];
        /* some scripts have no address, for example OP_RETURN with data */
        if (btc_address_from_script(out->script_pubkey, &btc_chainparams_main, address, sizeof(address)) != BTC_OK)
            snprintf(address, sizeof(address), "no address");
        printf("output %u: %" PRId64 " satoshis, %s, %s\n", (unsigned int)i, out->value,
               btc_tx_out_type_to_str(btc_script_classify(out->script_pubkey, NULL)), address);
    }
    btc_tx_free(tx);
    return BTC_OK;
}
/* [decode] */

int main(int argc, char* argv[])
{
    const btc_error error = print_tx(argc > 1 ? argv[1] : EXAMPLE_TX);
    if (error)
        fprintf(stderr, "%s\n", btc_error_to_str(error));
    return error ? 1 : 0;
}
