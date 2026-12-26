/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Sign a transaction without the builder. It has four inputs of different types, and the same key for all of them */

#include <btc/address.h>
#include <btc/chainparams.h>
#include <btc/cstr.h>
#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/hash.h>
#include <btc/script.h>
#include <btc/tx.h>
#include <btc/vector.h>

#include <stdio.h>

/* everybody knows this key, it is the number 1. Never use it for real bitcoins */
static const char* EXAMPLE_KEY = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

/* [sign] */
/* spent_outputs: the output that each input spends (btc_tx_out*), in the order of the inputs. Its amounts and scripts have
   to come from a source you trust */
static bool sign_all(btc_tx* tx, const vector* spent_outputs, const btc_key* key)
{
    btc_tx_sighash_cache cache;
    if (!btc_tx_sighash_cache_init(&cache, tx, spent_outputs))
        return false;
    for (size_t i = 0; i < tx->vin->len; i++) {
        enum btc_tx_sign_result result = btc_tx_sign_input_prevouts(tx, spent_outputs, &cache, i, key, SIGHASH_DEFAULT);
        if (result != BTC_SIGN_OK) {
            fprintf(stderr, "input %u: %s\n", (unsigned int)i, btc_tx_sign_result_to_str(result));
            return false;
        }
    }
    return true;
}
/* [sign] */

/* [add_input] */
/* Add an input, and remember the output that it spends */
static bool add_input(btc_tx* tx, vector* spent_outputs, const uint256 txid, uint32_t n, int64_t amount, const cstring* script)
{
    btc_tx_in* in = btc_tx_in_new();
    btc_hash_set(in->prevout.hash, txid);
    in->prevout.n = n;
    in->sequence = 0xfffffffd; /* a transaction with a higher fee can replace this one */
    vector_add(tx->vin, in);

    btc_tx_out* spent = btc_tx_out_new();
    spent->value = amount;
    spent->script_pubkey = cstr_new_cstr(script);
    return vector_add(spent_outputs, spent);
}
/* [add_input] */

static void free_output(void* out)
{
    btc_tx_out_free(out);
}

int main(void)
{
    static const btc_address_type types[] = {BTC_ADDRESS_P2PKH, BTC_ADDRESS_P2SH_P2WPKH, BTC_ADDRESS_P2WPKH, BTC_ADDRESS_P2TR};
    btc_key key;
    btc_pubkey pubkey;
    uint256 txid;
    if (!btc_ecc_start() || !btc_privkey_decode_wif(EXAMPLE_KEY, &btc_chainparams_main, &key) || !btc_pubkey_from_key(&key, &pubkey))
        return 1;
    btc_hash_clear(txid);
    txid[0] = 1; /* there is no such transaction */

    btc_tx* tx = btc_tx_new();
    vector* spent_outputs = vector_new(4, free_output);
    cstring* script = cstr_new_sz(64);
    tx->version = 2;
    bool ok = btc_tx_add_address_out(tx, &btc_chainparams_main, 390000, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    for (uint32_t i = 0; ok && i < 4; i++) {
        ok = btc_address_script_from_pubkey(&pubkey, types[i], script) == BTC_OK &&
             add_input(tx, spent_outputs, txid, i, 100000, script);
    }
    ok = ok && sign_all(tx, spent_outputs, &key);

    for (size_t i = 0; ok && i < tx->vin->len; i++) {
        const btc_tx_in* in = vector_idx(tx->vin, i);
        const btc_tx_out* spent = vector_idx(spent_outputs, i);
        printf("%s: %u bytes in the script, %u items in the witness\n", btc_tx_out_type_to_str(btc_script_classify(spent->script_pubkey, NULL)),
               in->script_sig ? (unsigned int)in->script_sig->len : 0, (unsigned int)in->witness_stack->len);
    }
    cstr_free(script, true);
    vector_free(spent_outputs, true);
    btc_tx_free(tx);
    btc_privkey_cleanse(&key);
    btc_ecc_stop();
    return ok ? 0 : 1;
}
