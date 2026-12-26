/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

//! @file
//! @ingroup tasks
//! Addresses: from a public key or a script to the address, and back to the script.
//!
//! If one of these functions fails, address_out is an empty string and script_out is empty. A buffer with
//! BTC_ADDRESS_MAX_SIZE bytes is enough for every address, a smaller one results in BTC_ERR_BUFFER_TOO_SMALL if the
//! address doesn't fit. None of the functions needs btc_ecc_start().

#ifndef __LIBBTC_ADDRESS_H__
#define __LIBBTC_ADDRESS_H__

#include "btc.h"
#include "chainparams.h"
#include "cstr.h"
#include "ecc_key.h"
#include "error.h"

LIBBTC_BEGIN_DECL

//! The types of addresses for a single key. The examples in the comments are from the main network.
typedef enum btc_address_type_ {
    BTC_ADDRESS_P2PKH = 0,   //!< `1...`, the original type
    BTC_ADDRESS_P2SH_P2WPKH, //!< `3...`, SegWit for senders that only know the first addresses
    BTC_ADDRESS_P2WPKH,      //!< `bc1q...`, SegWit version 0
    BTC_ADDRESS_P2TR,        //!< `bc1p...`, Taproot without scripts (BIP86)
} btc_address_type;

//! Get the address of a public key.
//!
//! @param pubkey for BTC_ADDRESS_P2TR, it is the internal key. It gets tweaked here
//! @return BTC_ERR_INVALID_KEY: not a valid key, or an uncompressed one, which only P2PKH can have
LIBBTC_API btc_error btc_address_from_pubkey(const btc_pubkey* pubkey, btc_address_type type, const btc_chainparams* chain, char* address_out, size_t address_size);

//! Get the script of an output that pays to this address of a public key.
//!
//! @param script_out has to exist, for example from cstr_new_sz(). Its content is replaced
//! @return see btc_address_from_pubkey()
LIBBTC_API btc_error btc_address_script_from_pubkey(const btc_pubkey* pubkey, btc_address_type type, cstring* script_out);

//! Get the address that belongs to the script of an output: P2PKH, P2SH, and every version of SegWit.
//!
//! @return BTC_ERR_UNSUPPORTED_SCRIPT: there is no address for all other scripts, for example a public key or OP_RETURN
LIBBTC_API btc_error btc_address_from_script(const cstring* script, const btc_chainparams* chain, char* address_out, size_t address_size);

//! Get the script of an output that pays to the address. This is also the way to check an address.
//!
//! @param script_out has to exist, for example from cstr_new_sz(). Its content is replaced
//! @return
//! - BTC_ERR_INVALID_ADDRESS: also if there is a typing error, the checksum finds it
//! - BTC_ERR_WRONG_NETWORK: it's a valid address for another chain. Testnet and regtest can't always be told apart,
//!   because only their SegWit addresses are different
LIBBTC_API btc_error btc_address_to_script(const char* address, const btc_chainparams* chain, cstring* script_out);

LIBBTC_END_DECL

#endif // __LIBBTC_ADDRESS_H__
