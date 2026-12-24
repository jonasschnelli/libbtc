/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

/* Signing the inputs of a transaction */

#include <btc/tx.h>

#include <limits.h>
#include <string.h>

#include <btc/ecc.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/serialize.h>
#include <btc/taproot.h>

#include "tx_internal.h"

const char* btc_tx_sign_result_to_str(const enum btc_tx_sign_result result)
{
    if (result == BTC_SIGN_OK) {
        return "OK";
    } else if (result == BTC_SIGN_INVALID_TX_OR_SCRIPT) {
        return "INVALID_TX_OR_SCRIPT";
    } else if (result == BTC_SIGN_INPUTINDEX_OUT_OF_RANGE) {
        return "INPUTINDEX_OUT_OF_RANGE";
    } else if (result == BTC_SIGN_INVALID_KEY) {
        return "INVALID_KEY";
    } else if (result == BTC_SIGN_NO_KEY_MATCH) {
        return "NO_KEY_MATCH";
    } else if (result == BTC_SIGN_UNKNOWN_SCRIPT_TYPE) {
        return "SIGN_UNKNOWN_SCRIPT_TYPE";
    } else if (result == BTC_SIGN_SIGHASH_FAILED) {
        return "SIGHASH_FAILED";
    } else if (result == BTC_SIGN_FAILED) {
        return "SIGN_FAILED";
    }
    return "UNKNOWN";
}

/* maximal size of a DER encoded signature (without hashtype) */
#define BTC_TX_MAX_DER_SIG_SIZE 72

/* any_script: also sign if the key doesn't match or if the type of the script is unknown, see btc_tx_sign_input
   cache may be NULL */
static enum btc_tx_sign_result sign_input(btc_tx* tx_in_out, const cstring* script, uint64_t amount, const btc_key* privkey, int inputindex, int sighashtype, bool any_script, const btc_tx_sighash_cache* cache, uint8_t* sigcompact_out, uint8_t* sigder_out, int* sigder_len_out)
{
    if (!tx_in_out || !tx_in_out->vin || !script) {
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    }
    // the signature only has room for one byte, and undefined types are not relayed by the network
    const int base_type = sighashtype & ~SIGHASH_ANYONECANPAY;
    if (base_type != SIGHASH_ALL && base_type != SIGHASH_NONE && base_type != SIGHASH_SINGLE) {
        return BTC_SIGN_SIGHASH_FAILED;
    }
    if (inputindex < 0 || (size_t)inputindex >= tx_in_out->vin->len) {
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    }
    if (!btc_privkey_is_valid(privkey)) {
        return BTC_SIGN_INVALID_KEY;
    }
    // calculate pubkey
    btc_pubkey pubkey;
    btc_pubkey_init(&pubkey);
    if (!btc_pubkey_from_key(privkey, &pubkey) || !btc_pubkey_is_valid(&pubkey)) {
        return BTC_SIGN_INVALID_KEY;
    }
    enum btc_tx_sign_result res = BTC_SIGN_OK;

    cstring* script_sign = cstr_new_cstr(script); // copy the script because we may modify it
    btc_tx_in* tx_in = vector_idx(tx_in_out->vin, inputindex);
    vector* script_pushes = vector_new(1, btc_free);

    cstring* witness_set_scriptsig = NULL; // required in order to set the P2SH-P2WPKH scriptSig
    enum btc_tx_out_type type = btc_script_classify(script, script_pushes);
    enum btc_sig_version sig_version = SIGVERSION_BASE;
    if (type == BTC_TX_WITNESS_V1_TAPROOT) {
        // needs a Schnorr signature of a different hash, an ECDSA signature is never valid
        vector_free(script_pushes, true);
        cstr_free(script_sign, true);
        return BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
    }
    if (type == BTC_TX_SCRIPTHASH) {
        // p2sh script, need the redeem script
        // the only one we can create on our own is the p2sh-p2wpkh of the given key
        cstring* redeem_script = cstr_new_sz(22);
        uint160 keyhash, redeem_script_hash;
        btc_pubkey_get_hash160(&pubkey, keyhash);
        btc_script_build_p2wpkh(redeem_script, keyhash);
        btc_script_get_scripthash(redeem_script, redeem_script_hash);
        cstr_free(redeem_script, true);
        if (script_pushes->len != 1 || memcmp(vector_idx(script_pushes, 0), redeem_script_hash, sizeof(uint160)) != 0) {
            res = BTC_SIGN_NO_KEY_MATCH; // sign anyways
        }

        vector_free(script_pushes, true);
        script_pushes = vector_new(1, btc_free);
        type = BTC_TX_WITNESS_V0_PUBKEYHASH;
        uint8_t* hash160 = btc_calloc(1, 20);
        btc_pubkey_get_hash160(&pubkey, hash160);
        vector_add(script_pushes, hash160);

        // set the script sig
        witness_set_scriptsig = cstr_new_sz(22);
        uint8_t version = 0;
        ser_varlen(witness_set_scriptsig, 22);
        ser_bytes(witness_set_scriptsig, &version, 1);
        ser_varlen(witness_set_scriptsig, 20);
        ser_bytes(witness_set_scriptsig, hash160, 20);
    }
    if (type == BTC_TX_PUBKEYHASH && script_pushes->len == 1) {
        // check if given private key matches the script
        uint160 hash160;
        btc_pubkey_get_hash160(&pubkey, hash160);
        uint160* hash160_in_script = vector_idx(script_pushes, 0);
        if (memcmp(hash160_in_script, hash160, sizeof(hash160)) != 0) {
            res = BTC_SIGN_NO_KEY_MATCH; // sign anyways
        }
    } else if (type == BTC_TX_WITNESS_V0_PUBKEYHASH && script_pushes->len == 1) {
        uint160* hash160_in_script = vector_idx(script_pushes, 0);
        sig_version = SIGVERSION_WITNESS_V0;

        // check if given private key matches the script
        uint160 hash160;
        btc_pubkey_get_hash160(&pubkey, hash160);
        if (memcmp(hash160_in_script, hash160, sizeof(hash160)) != 0) {
            res = BTC_SIGN_NO_KEY_MATCH; // sign anyways
        }

        cstr_resize(script_sign, 0);
        btc_script_build_p2pkh(script_sign, *hash160_in_script);
    } else {
        // unknown script, however, still try to create a signature (don't apply though)
        res = BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
    }
    vector_free(script_pushes, true);
    if (res != BTC_SIGN_OK && !any_script) {
        cstr_free(witness_set_scriptsig, true);
        cstr_free(script_sign, true);
        return res;
    }

    uint256 hash;
    memset(hash, 0, sizeof(hash));
    if (!btc_tx_sighash_internal(tx_in_out, script_sign, inputindex, sighashtype, amount, sig_version, cache, hash)) {
        cstr_free(witness_set_scriptsig, true);
        cstr_free(script_sign, true);
        return BTC_SIGN_SIGHASH_FAILED;
    }
    cstr_free(script_sign, true);
    // sign compact
    uint8_t sig[64];
    size_t siglen = 0;
    // form normalized DER signature & hashtype
    // the length of a DER signature varies (r and s have no leading zeros)
    unsigned char sigder_plus_hashtype[BTC_TX_MAX_DER_SIG_SIZE + 1];
    size_t sigderlen = BTC_TX_MAX_DER_SIG_SIZE;
    if (!btc_key_sign_hash_compact(privkey, hash, sig, &siglen) || siglen != sizeof(sig) ||
        !btc_ecc_compact_to_der_normalized(sig, sigder_plus_hashtype, &sigderlen)) {
        cstr_free(witness_set_scriptsig, true);
        return BTC_SIGN_FAILED;
    }
    sigder_plus_hashtype[sigderlen] = sighashtype;
    sigderlen += 1; //+hashtype
    if (sigcompact_out) {
        memcpy(sigcompact_out, sig, siglen);
    }
    if (sigder_out) {
        memcpy(sigder_out, sigder_plus_hashtype, sigderlen);
    }
    if (sigder_len_out) {
        *sigder_len_out = sigderlen;
    }

    // replace an existing signature instead of appending a second one
    // (inputs created with btc_tx_in_new have no script_sig)
    if (type == BTC_TX_PUBKEYHASH || type == BTC_TX_WITNESS_V0_PUBKEYHASH) {
        if (tx_in->script_sig) {
            cstr_resize(tx_in->script_sig, 0);
        } else {
            tx_in->script_sig = cstr_new_sz(128);
        }
        if (tx_in->witness_stack) {
            vector_resize(tx_in->witness_stack, 0);
        } else {
            tx_in->witness_stack = vector_new(2, btc_tx_in_witness_stack_free_cb);
        }
    }

    // apply signature depending on script type
    if (type == BTC_TX_PUBKEYHASH) {
        // apply DER sig
        ser_varlen(tx_in->script_sig, sigderlen);
        ser_bytes(tx_in->script_sig, sigder_plus_hashtype, sigderlen);

        // apply pubkey
        ser_varlen(tx_in->script_sig, pubkey.compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH);
        ser_bytes(tx_in->script_sig, pubkey.pubkey, pubkey.compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH);
    } else if (type == BTC_TX_WITNESS_V0_PUBKEYHASH) {
        // the script sig stays empty for native witness programs
        if (witness_set_scriptsig) {
            // apend the script sig in case of P2SH-P2WPKH
            cstr_append_cstr(tx_in->script_sig, witness_set_scriptsig);
            cstr_free(witness_set_scriptsig, true);
        }

        // fill witness stack (DER sig, pubkey)
        cstring* witness_item = cstr_new_buf(sigder_plus_hashtype, sigderlen);
        vector_add(tx_in->witness_stack, witness_item);

        witness_item = cstr_new_buf(pubkey.pubkey, pubkey.compressed ? BTC_ECKEY_COMPRESSED_LENGTH : BTC_ECKEY_UNCOMPRESSED_LENGTH);
        vector_add(tx_in->witness_stack, witness_item);
    } else {
        // append nothing
        res = BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
    }

    return res;
}

enum btc_tx_sign_result btc_tx_sign_input(btc_tx* tx_in_out, const cstring* script, uint64_t amount, const btc_key* privkey, int inputindex, int sighashtype, uint8_t* sigcompact_out, uint8_t* sigder_out, int* sigder_len_out)
{
    return sign_input(tx_in_out, script, amount, privkey, inputindex, sighashtype, true, NULL, sigcompact_out, sigder_out, sigder_len_out);
}

/* the checks that signing with the key and with a script have in common */
static enum btc_tx_sign_result check_taproot_input(const btc_tx* tx, const vector* spent_outputs, size_t index, const btc_key* key)
{
    if (!btc_tx_spent_outputs_are_complete(tx, spent_outputs))
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    if (index >= tx->vin->len)
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    if (!btc_tx_taproot_output_key(vector_idx(spent_outputs, index)))
        return BTC_SIGN_UNKNOWN_SCRIPT_TYPE;
    return btc_privkey_is_valid(key) ? BTC_SIGN_OK : BTC_SIGN_INVALID_KEY;
}

/* returns a signature with 64 bytes, or 65 with the hash type, or NULL if it fails */
static cstring* schnorr_sign(const uint8_t* private_key, const uint256 hash, int sighashtype)
{
    uint8_t sig[65], aux_rand[32];
    const bool ok = btc_random_bytes(aux_rand, sizeof(aux_rand), 0) && btc_ecc_schnorr_sign(private_key, hash, aux_rand, sig);
    btc_mem_zero(aux_rand, sizeof(aux_rand));
    sig[64] = (uint8_t)sighashtype;
    return ok ? cstr_new_buf(sig, sighashtype == SIGHASH_DEFAULT ? 64 : 65) : NULL;
}

/* takes the ownership of the witness. The script sig of a witness program is empty */
static void set_witness(btc_tx_in* tx_in, vector* witness)
{
    if (tx_in->script_sig)
        cstr_resize(tx_in->script_sig, 0);
    if (tx_in->witness_stack)
        vector_free(tx_in->witness_stack, true);
    tx_in->witness_stack = witness;
}

enum btc_tx_sign_result btc_tx_sign_taproot_key(btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, const uint8_t* merkle_root, int sighashtype)
{
    uint256 hash;
    uint8_t tweaked[32], tweaked_pubkey[32];
    cstring* sig = NULL;
    enum btc_tx_sign_result res = check_taproot_input(tx, spent_outputs, index, key);
    if (res != BTC_SIGN_OK)
        return res;
    if (!btc_tx_sighash_taproot(tx, spent_outputs, cache, index, sighashtype, hash))
        return BTC_SIGN_SIGHASH_FAILED;

    res = BTC_SIGN_FAILED;
    if (btc_taproot_tweak_privkey(key->privkey, merkle_root, tweaked) && btc_ecc_get_xonly_pubkey(tweaked, tweaked_pubkey, NULL)) {
        /* only sign if this is the key of the output */
        if (memcmp(tweaked_pubkey, btc_tx_taproot_output_key(vector_idx(spent_outputs, index)), sizeof(tweaked_pubkey)) != 0)
            res = BTC_SIGN_NO_KEY_MATCH;
        else if ((sig = schnorr_sign(tweaked, hash, sighashtype)))
            res = BTC_SIGN_OK;
    }
    btc_mem_zero(tweaked, sizeof(tweaked));
    if (res != BTC_SIGN_OK)
        return res;

    vector* witness = vector_new(1, btc_tx_in_witness_stack_free_cb);
    vector_add(witness, sig);
    set_witness(vector_idx(tx->vin, index), witness);
    return BTC_SIGN_OK;
}

enum btc_tx_sign_result btc_tx_sign_tapscript(const btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, const uint256 leaf_hash, uint32_t codesep_pos, int sighashtype, cstring* signature)
{
    uint256 hash;
    cstr_resize(signature, 0);
    const enum btc_tx_sign_result res = check_taproot_input(tx, spent_outputs, index, key);
    if (res != BTC_SIGN_OK)
        return res;
    if (!btc_tx_sighash_tapscript(tx, spent_outputs, cache, index, sighashtype, leaf_hash, codesep_pos, hash))
        return BTC_SIGN_SIGHASH_FAILED;
    cstring* sig = schnorr_sign(key->privkey, hash, sighashtype);
    if (!sig)
        return BTC_SIGN_FAILED;
    cstr_append_cstr(signature, sig);
    cstr_free(sig, true);
    return BTC_SIGN_OK;
}

bool btc_tx_set_tapscript_witness(btc_tx* tx, const vector* spent_outputs, size_t index, const vector* stack, const cstring* script, const cstring* control_block)
{
    size_t i;
    if (!btc_tx_spent_outputs_are_complete(tx, spent_outputs) || index >= tx->vin->len)
        return false;
    const uint8_t* output_key = btc_tx_taproot_output_key(vector_idx(spent_outputs, index));
    if (!output_key || !btc_taproot_verify_control_block(output_key, control_block, script))
        return false;
    for (i = 0; stack && i < stack->len; i++)
        if (!vector_idx(stack, i))
            return false;

    /* copy first: the items can be those of the old witness */
    vector* witness = vector_new(i + 2, btc_tx_in_witness_stack_free_cb);
    for (i = 0; stack && i < stack->len; i++)
        vector_add(witness, cstr_new_cstr(vector_idx(stack, i)));
    vector_add(witness, cstr_new_cstr(script));
    vector_add(witness, cstr_new_cstr(control_block));
    set_witness(vector_idx(tx->vin, index), witness);
    return true;
}

enum btc_tx_sign_result btc_tx_sign_input_prevouts(btc_tx* tx, const vector* spent_outputs, const btc_tx_sighash_cache* cache, size_t index, const btc_key* key, int sighashtype)
{
    if (!btc_tx_spent_outputs_are_complete(tx, spent_outputs))
        return BTC_SIGN_INVALID_TX_OR_SCRIPT;
    if (index >= tx->vin->len || index > INT_MAX)
        return BTC_SIGN_INPUTINDEX_OUT_OF_RANGE;
    const btc_tx_out* spent = vector_idx(spent_outputs, index);
    if (btc_tx_taproot_output_key(spent))
        return btc_tx_sign_taproot_key(tx, spent_outputs, cache, index, key, NULL, sighashtype);
    /* only Taproot has SIGHASH_DEFAULT, which means the same as SIGHASH_ALL */
    return sign_input(tx, spent->script_pubkey, (uint64_t)spent->value, key, (int)index, sighashtype == SIGHASH_DEFAULT ? SIGHASH_ALL : sighashtype, false, cache, NULL, NULL, NULL);
}
