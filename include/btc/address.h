/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Addresses of all types that libbtc knows: from a public key, from and to the script of an output */

#ifndef __LIBBTC_ADDRESS_H__
#define __LIBBTC_ADDRESS_H__

#include "btc.h"
#include "chainparams.h"
#include "cstr.h"
#include "ecc_key.h"
#include "error.h"

LIBBTC_BEGIN_DECL

/* the types of addresses for a single key */
typedef enum btc_address_type_ {
    BTC_ADDRESS_P2PKH = 0,   /* 1... */
    BTC_ADDRESS_P2SH_P2WPKH, /* 3..., SegWit for senders that only know the first addresses */
    BTC_ADDRESS_P2WPKH,      /* bc1q... */
    BTC_ADDRESS_P2TR,        /* bc1p..., Taproot without scripts (BIP86) */
} btc_address_type;

/* If one of these functions fails, address_out is an empty string and script_out is empty.
   BTC_ADDRESS_MAX_SIZE bytes are enough for every address. */

//! the address of a public key. For P2TR, it is the internal key
//! BTC_ERR_INVALID_KEY: not a valid key, or an uncompressed one, which only P2PKH can have
LIBBTC_API btc_error btc_address_from_pubkey(const btc_pubkey* pubkey, btc_address_type type, const btc_chainparams* chain, char* address_out, size_t address_size);

//! the script of an output that pays to this address of a public key. It replaces the content of script_out
//! fails like btc_address_from_pubkey
LIBBTC_API btc_error btc_address_script_from_pubkey(const btc_pubkey* pubkey, btc_address_type type, cstring* script_out);

//! the address that belongs to the script of an output: P2PKH, P2SH, and every version of SegWit
//! BTC_ERR_UNSUPPORTED_SCRIPT: there is no address for all other scripts, for example a public key or OP_RETURN
LIBBTC_API btc_error btc_address_from_script(const cstring* script, const btc_chainparams* chain, char* address_out, size_t address_size);

//! the script of an output that pays to the address. It replaces the content of script_out
//! BTC_ERR_WRONG_NETWORK: it's a valid address for another chain. Testnet and regtest can't always be told apart,
//! because only their SegWit addresses are different
LIBBTC_API btc_error btc_address_to_script(const char* address, const btc_chainparams* chain, cstring* script_out);

LIBBTC_END_DECL

#endif // __LIBBTC_ADDRESS_H__
