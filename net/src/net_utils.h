/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Helpers for the source files of btc_net */

#ifndef __LIBBTC_NET_UTILS_H__
#define __LIBBTC_NET_UTILS_H__

#include <string.h>

#include <btc/btc.h>
#include <btc/cstr.h>
#include <btc/net.h>
#include <btc/protocol.h>
#include <btc/random.h>
#include <btc/serialize.h>

/* nonces must not be predictable, but they are not worth failing for */
static inline void random_nonce(void* nonce_out, uint32_t len)
{
    if (!btc_random_bytes(nonce_out, len, 0))
        memset(nonce_out, 0, len);
}

/* true if the node accepts requests */
static inline bool node_is_ready(const btc_node* node)
{
    return (node->state & NODE_CONNECTED) != 0 && (node->state & (NODE_ERRORED | NODE_MISBEHAVED)) == 0 && node->version_handshake;
}

static inline void node_send_message(btc_node* node, const char* command, const void* payload, size_t len)
{
    cstring* msg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, command, payload, (uint32_t)len);
    btc_node_send(node, msg);
    cstr_free(msg, true);
}

/* A node doesn't tell us if it doesn't have what we have requested. But it answers in the right order, so after the
   "pong" with this nonce there won't be anything else */
static inline void node_send_ping_after_request(btc_node* node, uint8_t nonce_out[8])
{
    random_nonce(nonce_out, 8);
    node_send_message(node, BTC_MSG_PING, nonce_out, 8);
}

/* ask for a block including the witnesses, and send a ping */
static inline void node_request_block(btc_node* node, const uint256 hash, uint8_t nonce_out[8])
{
    btc_p2p_inv_msg item;
    cstring* payload = cstr_new_sz(64);
    btc_p2p_msg_inv_init(&item, MSG_WITNESS_BLOCK, hash);
    ser_varlen(payload, 1);
    btc_p2p_msg_inv_ser(&item, payload);
    node_send_message(node, BTC_MSG_GETDATA, payload->str, payload->len);
    cstr_free(payload, true);
    node_send_ping_after_request(node, nonce_out);
}

#endif // __LIBBTC_NET_UTILS_H__
