/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/address.h>

#include <string.h>

#include <btc/base58.h>
#include <btc/script.h>
#include <btc/segwit_addr.h>
#include <btc/taproot.h>

/* checks the parameters for the result, and makes it an empty string */
static bool init_output(char* address_out, size_t address_size)
{
    if (!address_out || address_size == 0)
        return false;
    address_out[0] = 0;
    return true;
}

static btc_error copy_address(const char* address, char* address_out, size_t address_size)
{
    const size_t size = strlen(address) + 1;
    if (size > address_size)
        return BTC_ERR_BUFFER_TOO_SMALL;
    memcpy(address_out, address, size);
    return BTC_OK;
}

btc_error btc_address_script_from_pubkey(const btc_pubkey* pubkey, btc_address_type type, cstring* script_out)
{
    uint160 hash160;
    uint8_t output_key[32];
    if (!script_out)
        return BTC_ERR_INVALID_ARGUMENT;
    cstr_resize(script_out, 0);
    if (!pubkey || type < BTC_ADDRESS_P2PKH || type > BTC_ADDRESS_P2TR)
        return BTC_ERR_INVALID_ARGUMENT;
    /* nobody could spend from the address of an invalid key, and SegWit only allows compressed ones */
    if (!btc_pubkey_is_valid(pubkey) || (type != BTC_ADDRESS_P2PKH && !pubkey->compressed))
        return BTC_ERR_INVALID_KEY;

    btc_pubkey_get_hash160(pubkey, hash160);
    if (type == BTC_ADDRESS_P2PKH) {
        btc_script_build_p2pkh(script_out, hash160);
    } else if (type == BTC_ADDRESS_P2TR) {
        /* the first byte is the parity of Y, which Taproot doesn't use */
        if (!btc_taproot_tweak_pubkey(pubkey->pubkey + 1, NULL, output_key, NULL))
            return BTC_ERR_INVALID_KEY;
        btc_script_build_witnessprogram(script_out, 1, output_key, sizeof(output_key));
    } else {
        btc_script_build_p2wpkh(script_out, hash160);
        if (type == BTC_ADDRESS_P2SH_P2WPKH) {
            btc_script_get_scripthash(script_out, hash160);
            btc_script_build_p2sh(script_out, hash160);
        }
    }
    return BTC_OK;
}

btc_error btc_address_from_pubkey(const btc_pubkey* pubkey, btc_address_type type, const btc_chainparams* chain, char* address_out, size_t address_size)
{
    if (!init_output(address_out, address_size) || !chain)
        return BTC_ERR_INVALID_ARGUMENT;

    cstring* script = cstr_new_sz(34);
    btc_error err = btc_address_script_from_pubkey(pubkey, type, script);
    if (!err)
        err = btc_address_from_script(script, chain, address_out, address_size);
    cstr_free(script, true);
    return err;
}

btc_error btc_address_from_script(const cstring* script, const btc_chainparams* chain, char* address_out, size_t address_size)
{
    char address[BTC_ADDRESS_MAX_SIZE];
    uint8_t version, program[40];
    int program_len;
    bool ok;
    if (!init_output(address_out, address_size) || !script || !chain)
        return BTC_ERR_INVALID_ARGUMENT;

    const uint8_t* data = (const uint8_t*)script->str;
    if (btc_script_is_witnessprogram(script, &version, program, &program_len)) {
        /* refuses version 0 with a length that isn't defined */
        ok = btc_segwit_addr_encode(address, chain->bech32_hrp, version, program, (size_t)program_len) == 1;
    } else {
        /* these scripts have a fixed form, so the position of the hash is known */
        const enum btc_tx_out_type type = btc_script_classify(script, NULL);
        ok = (type == BTC_TX_PUBKEYHASH && btc_p2pkh_addr_from_hash160(data + 3, chain, address, sizeof(address))) ||
             (type == BTC_TX_SCRIPTHASH && btc_p2sh_addr_from_hash160(data + 2, chain, address, sizeof(address)));
    }
    return ok ? copy_address(address, address_out, address_size) : BTC_ERR_UNSUPPORTED_SCRIPT;
}

/* returns false, and an empty script, if the address isn't one of this chain */
static bool address_to_script(const char* address, const btc_chainparams* chain, cstring* script_out)
{
    /* base58: version byte + hash160, other lengths are not an address
       (btc_base58_decode_check includes the 4 checksum bytes in the length) */
    uint8_t buf[128];
    if (btc_base58_decode_check(address, buf, sizeof(buf)) == 1 + sizeof(uint160) + 4) {
        if (buf[0] == chain->b58prefix_pubkey_address)
            return btc_script_build_p2pkh(script_out, &buf[1]);
        if (buf[0] == chain->b58prefix_script_address)
            return btc_script_build_p2sh(script_out, &buf[1]);
        return false;
    }

    /* bech32 (witness version 0) or bech32m (version 1-16) */
    int version = 0;
    uint8_t program[40] = {0};
    size_t programlen = 0;
    return btc_segwit_addr_decode(&version, program, &programlen, chain->bech32_hrp, address) == 1 &&
           btc_script_build_witnessprogram(script_out, version, program, programlen);
}

btc_error btc_address_to_script(const char* address, const btc_chainparams* chain, cstring* script_out)
{
    static const btc_chainparams* const chains[] = {&btc_chainparams_main, &btc_chainparams_test, &btc_chainparams_regtest};
    if (!script_out)
        return BTC_ERR_INVALID_ARGUMENT;
    cstr_resize(script_out, 0);
    if (!address || !chain)
        return BTC_ERR_INVALID_ARGUMENT;

    if (address_to_script(address, chain, script_out))
        return BTC_OK;
    for (size_t i = 0; i < sizeof(chains) / sizeof(chains[0]); i++) {
        if (address_to_script(address, chains[i], script_out)) {
            cstr_resize(script_out, 0);
            return BTC_ERR_WRONG_NETWORK;
        }
    }
    return BTC_ERR_INVALID_ADDRESS;
}
