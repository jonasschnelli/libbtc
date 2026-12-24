/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Creates a transaction from inputs, outputs and a fee rate, and signs it:

     btc_txbuilder* builder = btc_txbuilder_new(&btc_chainparams_main);
     btc_txbuilder_add_input(builder, txid, 0, 100000, "bc1q...");
     btc_txbuilder_add_output(builder, "bc1p...", 60000);
     btc_txbuilder_set_change(builder, "bc1q...", 5000);
     btc_txbuilder_add_key(builder, &key);
     btc_error err = btc_txbuilder_sign(builder, &tx);
     btc_txbuilder_free(builder);

   The builder doesn't choose the inputs, that is the task of a wallet.

   All amounts are in satoshis. The amounts and addresses of the inputs have to come from
   a source that you trust, for example your own node: the fee is the difference between
   inputs and outputs. If an input is worth more than you were told, the rest is lost.

   After the first error, a builder is useless: this error is the result of everything that
   creates or signs a transaction. So it's safe to only check the last call. Without this
   rule, a missing output would not be noticed, and the miner would get its amount. */

#ifndef __LIBBTC_TXBUILDER_H__
#define __LIBBTC_TXBUILDER_H__

#include "btc.h"
#include "chainparams.h"
#include "cstr.h"
#include "ecc_key.h"
#include "error.h"
#include "tx.h"

LIBBTC_BEGIN_DECL

typedef struct btc_txbuilder_ btc_txbuilder;

//! the default limits for the fee, the same as in Bitcoin Core: 0.1 BTC, and 0.1 BTC per 1,000 virtual bytes
#define BTC_TXBUILDER_MAX_FEE 10000000
#define BTC_TXBUILDER_MAX_FEE_RATE 10000000

LIBBTC_API btc_txbuilder* btc_txbuilder_new(const btc_chainparams* chain);

//! also erases the private keys. builder may be NULL
LIBBTC_API void btc_txbuilder_free(btc_txbuilder* builder);

//! spend an output. txid is in the byte order of the network, see btc_txid_from_hex
//! amount and address (or script): what this output has
//! P2PKH, P2WPKH, P2TR without scripts (BIP86), and P2SH, which has to be the P2SH-P2WPKH address of a key
//! BTC_ERR_DUPLICATE_INPUT, BTC_ERR_UNSUPPORTED_SCRIPT for all other types of outputs,
//! BTC_ERR_INVALID_AMOUNT also if all inputs together have more than BTC_MAX_MONEY
LIBBTC_API btc_error btc_txbuilder_add_input(btc_txbuilder* builder, const uint256 txid, uint32_t vout, int64_t amount, const char* address);
LIBBTC_API btc_error btc_txbuilder_add_input_script(btc_txbuilder* builder, const uint256 txid, uint32_t vout, int64_t amount, const cstring* script);

//! pay to an address, or to any script. The outputs keep their order
//! Nodes don't relay a transaction that pays less than the dust limit, see btc_script_get_dust_limit
LIBBTC_API btc_error btc_txbuilder_add_output(btc_txbuilder* builder, const char* address, int64_t amount);
LIBBTC_API btc_error btc_txbuilder_add_output_script(btc_txbuilder* builder, const cstring* script, int64_t amount);

//! add an OP_RETURN output with 1 to 80 bytes and no amount
LIBBTC_API btc_error btc_txbuilder_add_data(btc_txbuilder* builder, const uint8_t* data, size_t size);

//! what remains after the outputs and the fee goes to this address, with one more output at the end
//! fee_rate: satoshis per 1,000 virtual bytes, so 5000 is 5 sat/vB. The size is known before signing, except for a few
//! bytes. The largest possible size is used, so the real fee rate is never lower
//! If the change is less than the dust limit, there is no such output, and it becomes part of the fee
//! Without a change address, the complete difference between inputs and outputs is the fee
LIBBTC_API btc_error btc_txbuilder_set_change(btc_txbuilder* builder, const char* address, int64_t fee_rate);

//! refuse to create a transaction with a higher fee (BTC_ERR_FEE_TOO_HIGH). This finds a forgotten change address
//! max_fee: satoshis, max_fee_rate: satoshis per 1,000 virtual bytes. BTC_MAX_MONEY turns a limit off
LIBBTC_API btc_error btc_txbuilder_set_fee_limit(btc_txbuilder* builder, int64_t max_fee, int64_t max_fee_rate);

//! the sequence of all inputs. The default is 0xfffffffd: a transaction with a higher fee can replace this one (BIP125),
//! and the lock time is active. It is not active if the sequence is 0xffffffff
LIBBTC_API btc_error btc_txbuilder_set_sequence(btc_txbuilder* builder, uint32_t sequence);

//! the first block (or the time, from 500000000 on) that can contain the transaction. The default is 0
LIBBTC_API btc_error btc_txbuilder_set_locktime(btc_txbuilder* builder, uint32_t locktime);

//! add a private key. The builder finds out which inputs it belongs to, and keeps a copy until btc_txbuilder_free
//! needs btc_ecc_start
LIBBTC_API btc_error btc_txbuilder_add_key(btc_txbuilder* builder, const btc_key* key);

//! what the transaction will be, for example to show it before signing. Each of the pointers may be NULL
//! change_out is 0 if there is no such output, vsize_out is the largest possible size with signatures
//! fails like btc_txbuilder_sign, apart from the keys
LIBBTC_API btc_error btc_txbuilder_get_fee(const btc_txbuilder* builder, int64_t* fee_out, int64_t* change_out, size_t* vsize_out);

//! create the transaction without signatures. Free tx_out with btc_tx_free, it is NULL after an error
LIBBTC_API btc_error btc_txbuilder_create(const btc_txbuilder* builder, btc_tx** tx_out);

//! create the transaction and sign all inputs (SIGHASH_DEFAULT for P2TR, SIGHASH_ALL for the others)
//! needs btc_ecc_start and the system RNG. Free tx_out with btc_tx_free, it is NULL after an error:
//! - the first error of all calls before
//! - BTC_ERR_INVALID_ARGUMENT: no inputs, or no outputs and no change
//! - BTC_ERR_INSUFFICIENT_FUNDS, BTC_ERR_FEE_TOO_HIGH, BTC_ERR_TX_TOO_LARGE
//! - BTC_ERR_NO_KEY: there is an input that none of the keys belongs to
//! - BTC_ERR_SIGNING_FAILED
LIBBTC_API btc_error btc_txbuilder_sign(const btc_txbuilder* builder, btc_tx** tx_out);

LIBBTC_END_DECL

#endif // __LIBBTC_TXBUILDER_H__
