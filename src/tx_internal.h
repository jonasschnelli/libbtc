/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* What tx.c, tx_sighash.c and tx_sign.c share */

#ifndef __LIBBTC_TX_INTERNAL_H__
#define __LIBBTC_TX_INTERNAL_H__

#include <btc/tx.h>

/* frees one item (cstring*) of a witness stack, for vector_new */
void btc_tx_in_witness_stack_free_cb(void* data);

/* btc_tx_sighash with a cache, which may be NULL. It is only used for SIGVERSION_WITNESS_V0 */
bool btc_tx_sighash_internal(const btc_tx* tx_to, const cstring* fromPubKey, unsigned int in_num, int hashtype, const uint64_t amount, const enum btc_sig_version sigversion, const btc_tx_sighash_cache* cache, uint256 hash);

/* Taproot (BIP341) commits to all spent outputs, so there must be one for each input */
bool btc_tx_spent_outputs_are_complete(const btc_tx* tx, const vector* spent_outputs);

/* returns the output key (32 bytes) of a P2TR output, or NULL */
const uint8_t* btc_tx_taproot_output_key(const btc_tx_out* tx_out);

#endif // __LIBBTC_TX_INTERNAL_H__
