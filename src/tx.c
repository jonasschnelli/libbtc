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

#include <btc/tx.h>

#include <string.h>

#include <btc/base58.h>
#include <btc/buffer.h>
#include <btc/ecc_key.h>
#include <btc/memory.h>
#include <btc/segwit_addr.h>
#include <btc/serialize.h>
#include <btc/sha2.h>

#include "tx_internal.h"

void btc_tx_in_free(btc_tx_in* tx_in)
{
    if (!tx_in)
        return;

    memset(&tx_in->prevout.hash, 0, sizeof(tx_in->prevout.hash));
    tx_in->prevout.n = 0;

    if (tx_in->script_sig) {
        cstr_free(tx_in->script_sig, true);
        tx_in->script_sig = NULL;
    }

    if (tx_in->witness_stack) {
        vector_free(tx_in->witness_stack, true);
        tx_in->witness_stack = NULL;
    }

    memset(tx_in, 0, sizeof(*tx_in));
    btc_free(tx_in);
}

// callback for vector free function
void btc_tx_in_free_cb(void* data)
{
    if (!data)
        return;

    btc_tx_in* tx_in = data;
    btc_tx_in_free(tx_in);
}

void btc_tx_in_witness_stack_free_cb(void* data)
{
    if (!data)
        return;

    cstring* stack_item = data;
    cstr_free(stack_item, true);
}

btc_tx_in* btc_tx_in_new(void)
{
    btc_tx_in* tx_in;
    tx_in = btc_calloc(1, sizeof(*tx_in));
    memset(&tx_in->prevout, 0, sizeof(tx_in->prevout));
    tx_in->sequence = UINT32_MAX;

    tx_in->witness_stack = vector_new(0, btc_tx_in_witness_stack_free_cb); /* legacy inputs never fill it */
    return tx_in;
}

void btc_tx_out_free(btc_tx_out* tx_out)
{
    if (!tx_out)
        return;
    tx_out->value = 0;

    if (tx_out->script_pubkey) {
        cstr_free(tx_out->script_pubkey, true);
        tx_out->script_pubkey = NULL;
    }

    memset(tx_out, 0, sizeof(*tx_out));
    btc_free(tx_out);
}

void btc_tx_out_free_cb(void* data)
{
    if (!data)
        return;

    btc_tx_out* tx_out = data;
    btc_tx_out_free(tx_out);
}

btc_tx_out* btc_tx_out_new(void)
{
    btc_tx_out* tx_out;
    tx_out = btc_calloc(1, sizeof(*tx_out));

    return tx_out;
}

void btc_tx_free(btc_tx* tx)
{
    if (!tx)
        return;

    if (tx->vin)
        vector_free(tx->vin, true);

    if (tx->vout)
        vector_free(tx->vout, true);

    btc_free(tx);
}

btc_tx* btc_tx_new(void)
{
    btc_tx* tx;
    tx = btc_calloc(1, sizeof(*tx));
    tx->vin = vector_new(8, btc_tx_in_free_cb);
    tx->vout = vector_new(8, btc_tx_out_free_cb);
    tx->version = 1;
    tx->locktime = 0;
    return tx;
}

bool btc_tx_in_deserialize(btc_tx_in* tx_in, struct const_buffer* buf)
{
    if (!deser_u256(tx_in->prevout.hash, buf))
        return false;
    if (!deser_u32(&tx_in->prevout.n, buf))
        return false;
    if (!deser_varstr(&tx_in->script_sig, buf))
        return false;
    if (!deser_u32(&tx_in->sequence, buf))
        return false;
    return true;
}

bool btc_tx_out_deserialize(btc_tx_out* tx_out, struct const_buffer* buf)
{
    if (!deser_s64(&tx_out->value, buf))
        return false;
    if (!deser_varstr(&tx_out->script_pubkey, buf))
        return false;
    return true;
}

/* smallest possible serialized size of an input (outpoint, empty script, sequence)
   and of an output (value, empty script) */
enum {
    BTC_TX_IN_MIN_SIZE = 32 + 4 + 1 + 4,
    BTC_TX_OUT_MIN_SIZE = 8 + 1,
};

static bool btc_tx_deserialize_witness(btc_tx_in* tx_in, struct const_buffer* buf)
{
    uint32_t vlen;
    if (!deser_varlen(&vlen, buf))
        return false;

    /* each item needs at least one byte for its length */
    if (vlen > buf->len)
        return false;

    for (uint32_t i = 0; i < vlen; i++) {
        cstring* witness_item = NULL;
        if (!deser_varstr(&witness_item, buf))
            return false;
        vector_add(tx_in->witness_stack, witness_item); // vector is responsible for freeing the items memory
    }
    return true;
}

int btc_tx_deserialize(const unsigned char* tx_serialized, size_t inlen, btc_tx* tx, size_t* consumed_length, bool allow_witness)
{
    struct const_buffer buf = {tx_serialized, inlen};
    if (consumed_length)
        *consumed_length = 0;

    // tx needs to be initialized
    if (!deser_s32(&tx->version, &buf))
        return false;

    uint32_t vlen;
    if (!deser_varlen(&vlen, &buf))
        return false;

    uint8_t flags = 0;
    bool has_vout = true;
    if (vlen == 0 && allow_witness) {
        /* We read a dummy or an empty vin. */
        if (!deser_bytes(&flags, &buf, 1))
            return false;
        if (flags != 0) {
            // contains witness, deser the vin len
            if (!deser_varlen(&vlen, &buf))
                return false;
        } else {
            // empty vin, the byte we just read was the length of an empty vout
            has_vout = false;
        }
    }

    /* don't allocate memory for elements that can't be part of the buffer */
    if (vlen > buf.len / BTC_TX_IN_MIN_SIZE)
        return false;

    uint32_t i;
    for (i = 0; i < vlen; i++) {
        btc_tx_in* tx_in = btc_tx_in_new();

        if (!btc_tx_in_deserialize(tx_in, &buf)) {
            btc_tx_in_free(tx_in);
            return false;
        } else {
            vector_add(tx->vin, tx_in);
        }
    }

    if (has_vout) {
        if (!deser_varlen(&vlen, &buf))
            return false;
        if (vlen > buf.len / BTC_TX_OUT_MIN_SIZE)
            return false;
        for (i = 0; i < vlen; i++) {
            btc_tx_out* tx_out = btc_tx_out_new();

            if (!btc_tx_out_deserialize(tx_out, &buf)) {
                btc_tx_out_free(tx_out);
                return false;
            } else {
                vector_add(tx->vout, tx_out);
            }
        }
    }

    if (flags & 1) {
        /* The witness flag is present, and we support witnesses. */
        flags ^= 1;
        for (size_t j = 0; j < tx->vin->len; j++) {
            if (!btc_tx_deserialize_witness(vector_idx(tx->vin, j), &buf))
                return false;
        }
        if (!btc_tx_has_witness(tx)) {
            /* It's illegal to encode witnesses when all witness stacks are empty. */
            return false;
        }
    }
    if (flags) {
        /* Unknown flag in the serialization */
        return false;
    }

    if (!deser_u32(&tx->locktime, &buf))
        return false;

    if (consumed_length)
        *consumed_length = inlen - buf.len;
    return true;
}

void btc_tx_in_serialize(cstring* s, const btc_tx_in* tx_in)
{
    ser_u256(s, tx_in->prevout.hash);
    ser_u32(s, tx_in->prevout.n);
    ser_varstr(s, tx_in->script_sig);
    ser_u32(s, tx_in->sequence);
}

void btc_tx_out_serialize(cstring* s, const btc_tx_out* tx_out)
{
    ser_s64(s, tx_out->value);
    ser_varstr(s, tx_out->script_pubkey);
}

bool btc_tx_has_witness(const btc_tx* tx)
{
    if (!tx->vin)
        return false;

    for (size_t i = 0; i < tx->vin->len; i++) {
        btc_tx_in* tx_in = vector_idx(tx->vin, i);
        if (tx_in->witness_stack != NULL && tx_in->witness_stack->len > 0) {
            return true;
        }
    }
    return false;
}

void btc_tx_serialize(cstring* s, const btc_tx* tx, bool allow_witness)
{
    ser_s32(s, tx->version);
    uint8_t flags = 0;
    // Consistency check
    if (allow_witness) {
        /* Check whether witnesses need to be serialized. */
        if (btc_tx_has_witness(tx)) {
            flags |= 1;
        }
    }
    if (flags) {
        /* Use extended format in case witnesses are to be serialized. */
        uint8_t dummy = 0;
        ser_bytes(s, &dummy, 1);
        ser_bytes(s, &flags, 1);
    }

    ser_varlen(s, tx->vin ? tx->vin->len : 0);

    unsigned int i;
    if (tx->vin) {
        for (i = 0; i < tx->vin->len; i++) {
            btc_tx_in* tx_in;

            tx_in = vector_idx(tx->vin, i);
            btc_tx_in_serialize(s, tx_in);
        }
    }

    ser_varlen(s, tx->vout ? tx->vout->len : 0);

    if (tx->vout) {
        for (i = 0; i < tx->vout->len; i++) {
            btc_tx_out* tx_out;

            tx_out = vector_idx(tx->vout, i);
            btc_tx_out_serialize(s, tx_out);
        }
    }

    if (flags & 1) {
        // serialize the witness stack
        if (tx->vin) {
            for (i = 0; i < tx->vin->len; i++) {
                btc_tx_in* tx_in;
                tx_in = vector_idx(tx->vin, i);
                /* every input needs a witness stack size, also if there is no stack */
                size_t stack_len = tx_in->witness_stack ? tx_in->witness_stack->len : 0;
                ser_varlen(s, stack_len);
                for (size_t j = 0; j < stack_len; j++) {
                    cstring* item = vector_idx(tx_in->witness_stack, j);
                    ser_varstr(s, item);
                }
            }
        }
    }

    ser_u32(s, tx->locktime);
}

void btc_tx_hash(const btc_tx* tx, uint256 hashout)
{
    cstring* txser = cstr_new_sz(1024);
    btc_tx_serialize(txser, tx, false);

    btc_hash((const uint8_t*)txser->str, txser->len, hashout);
    cstr_free(txser, true);
}

void btc_tx_in_copy(btc_tx_in* dest, const btc_tx_in* src)
{
    memcpy(&dest->prevout, &src->prevout, sizeof(dest->prevout));
    dest->sequence = src->sequence;

    if (!src->script_sig)
        dest->script_sig = NULL;
    else {
        dest->script_sig = cstr_new_sz(src->script_sig->len);
        cstr_append_buf(dest->script_sig,
                        src->script_sig->str,
                        src->script_sig->len);
    }

    if (!src->witness_stack)
        dest->witness_stack = NULL;
    else {
        dest->witness_stack = vector_new(src->witness_stack->len, btc_tx_in_witness_stack_free_cb);
        for (unsigned int i = 0; i < src->witness_stack->len; i++) {
            cstring* witness_item = vector_idx(src->witness_stack, i);
            cstring* item_cpy = cstr_new_cstr(witness_item);
            vector_add(dest->witness_stack, item_cpy);
        }
    }
}

void btc_tx_out_copy(btc_tx_out* dest, const btc_tx_out* src)
{
    dest->value = src->value;

    if (!src->script_pubkey)
        dest->script_pubkey = NULL;
    else {
        dest->script_pubkey = cstr_new_sz(src->script_pubkey->len);
        cstr_append_buf(dest->script_pubkey,
                        src->script_pubkey->str,
                        src->script_pubkey->len);
    }
}

void btc_tx_copy(btc_tx* dest, const btc_tx* src)
{
    if (dest == src)
        return;

    dest->version = src->version;
    dest->locktime = src->locktime;

    if (dest->vin) {
        vector_free(dest->vin, true);
        dest->vin = NULL;
    }
    if (dest->vout) {
        vector_free(dest->vout, true);
        dest->vout = NULL;
    }

    if (src->vin) {
        unsigned int i;

        dest->vin = vector_new(src->vin->len, btc_tx_in_free_cb);

        for (i = 0; i < src->vin->len; i++) {
            btc_tx_in *tx_in_old, *tx_in_new;

            tx_in_old = vector_idx(src->vin, i);
            tx_in_new = btc_calloc(1, sizeof(*tx_in_new));
            btc_tx_in_copy(tx_in_new, tx_in_old);
            vector_add(dest->vin, tx_in_new);
        }
    }

    if (src->vout) {
        unsigned int i;

        dest->vout = vector_new(src->vout->len,
                                btc_tx_out_free_cb);

        for (i = 0; i < src->vout->len; i++) {
            btc_tx_out *tx_out_old, *tx_out_new;

            tx_out_old = vector_idx(src->vout, i);
            tx_out_new = btc_calloc(1, sizeof(*tx_out_new));
            btc_tx_out_copy(tx_out_new, tx_out_old);
            vector_add(dest->vout, tx_out_new);
        }
    }
}

bool btc_tx_add_data_out(btc_tx* tx, const int64_t amount, const uint8_t* data, const size_t datalen)
{
    if (datalen > 80 || amount < 0)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();

    tx_out->script_pubkey = cstr_new_sz(datalen + 3); /* OP_RETURN, up to 2 bytes for the push */
    btc_script_append_op(tx_out->script_pubkey, OP_RETURN);
    btc_script_append_pushdata(tx_out->script_pubkey, (unsigned char*)data, datalen);

    tx_out->value = amount;

    vector_add(tx->vout, tx_out);

    return true;
}

bool btc_tx_add_puzzle_out(btc_tx* tx, const int64_t amount, const uint8_t* puzzle, const size_t puzzlelen)
{
    /* OP_HASH256 results in 32 bytes, anything else could never be spent */
    if (puzzlelen != BTC_HASH_LENGTH || amount < 0)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();

    tx_out->script_pubkey = cstr_new_sz(puzzlelen + 3); /* OP_HASH256, push, OP_EQUAL */
    btc_script_append_op(tx_out->script_pubkey, OP_HASH256);
    btc_script_append_pushdata(tx_out->script_pubkey, (unsigned char*)puzzle, puzzlelen);
    btc_script_append_op(tx_out->script_pubkey, OP_EQUAL);
    tx_out->value = amount;

    vector_add(tx->vout, tx_out);

    return true;
}

bool btc_tx_add_address_out(btc_tx* tx, const btc_chainparams* chain, int64_t amount, const char* address)
{
    if (!address || amount < 0)
        return false;

    /* base58: version byte + hash160, other lengths are not an address
       (btc_base58_decode_check includes the 4 checksum bytes in the length) */
    uint8_t buf[128];
    if (btc_base58_decode_check(address, buf, sizeof(buf)) == 1 + sizeof(uint160) + 4) {
        if (buf[0] == chain->b58prefix_pubkey_address)
            return btc_tx_add_p2pkh_hash160_out(tx, amount, &buf[1]);
        if (buf[0] == chain->b58prefix_script_address)
            return btc_tx_add_p2sh_hash160_out(tx, amount, &buf[1]);
        return false;
    }

    /* bech32 (witness version 0) or bech32m (version 1-16) */
    int version = 0;
    uint8_t program[40] = {0};
    size_t programlen = 0;
    if (btc_segwit_addr_decode(&version, program, &programlen, chain->bech32_hrp, address) != 1)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();
    tx_out->script_pubkey = cstr_new_sz(programlen + 2); /* version and push */
    if (!btc_script_build_witnessprogram(tx_out->script_pubkey, version, program, programlen)) {
        btc_tx_out_free(tx_out);
        return false;
    }
    tx_out->value = amount;
    vector_add(tx->vout, tx_out);
    return true;
}

bool btc_tx_add_p2pkh_hash160_out(btc_tx* tx, int64_t amount, uint160 hash160)
{
    if (amount < 0)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();

    tx_out->script_pubkey = cstr_new_sz(sizeof(uint160) + 5); /* four opcodes and the push */
    btc_script_build_p2pkh(tx_out->script_pubkey, hash160);

    tx_out->value = amount;

    vector_add(tx->vout, tx_out);

    return true;
}

bool btc_tx_add_p2sh_hash160_out(btc_tx* tx, int64_t amount, uint160 hash160)
{
    if (amount < 0)
        return false;

    btc_tx_out* tx_out = btc_tx_out_new();

    tx_out->script_pubkey = cstr_new_sz(sizeof(uint160) + 3); /* two opcodes and the push */
    btc_script_build_p2sh(tx_out->script_pubkey, hash160);

    tx_out->value = amount;

    vector_add(tx->vout, tx_out);

    return true;
}

bool btc_tx_add_p2pkh_out(btc_tx* tx, int64_t amount, const btc_pubkey* pubkey)
{
    uint160 hash160;
    btc_pubkey_get_hash160(pubkey, hash160);
    return btc_tx_add_p2pkh_hash160_out(tx, amount, hash160);
}

bool btc_tx_outpoint_is_null(btc_tx_outpoint* tx)
{
    return btc_hash_is_empty(tx->hash) && tx->n == UINT32_MAX;
}

bool btc_tx_is_coinbase(btc_tx* tx)
{
    if (tx->vin && tx->vin->len == 1) {
        btc_tx_in* vin = vector_idx(tx->vin, 0);

        return btc_tx_outpoint_is_null(&vin->prevout);
    }
    return false;
}
