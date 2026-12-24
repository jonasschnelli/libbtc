/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/netblock.h>

#include <inttypes.h>
#include <string.h>
#include <time.h>

#include <btc/buffer.h>
#include <btc/cstr.h>
#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>
#include <btc/validation.h>

#include "net_utils.h"

/* one input, one output and no scripts */
static const size_t MIN_TX_SIZE = 60;
static const size_t BLOCK_HEADER_SIZE = 80;
/* a node that doesn't answer for this time is replaced. A block can have 4 MB */
static const uint64_t MAX_RESPONSE_TIME_S = 120;
/* A node could claim that a block doesn't exist, so ask others too */
static const int MAX_NOT_FOUND = 3;
/* One day after the activation on the main chain. Since then, a commitment always comes with witnesses */
static const uint32_t SEGWIT_ACTIVE_TIME = 1503626400;

/* =================================== */
/* BLOCKS */
/* =================================== */

/* the last output that starts like this contains the commitment (BIP141) */
static const uint8_t* find_witness_commitment(const btc_tx* coinbase)
{
    static const uint8_t start[6] = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    for (size_t i = coinbase->vout->len; i > 0; i--) {
        const btc_tx_out* out = vector_idx(coinbase->vout, i - 1);
        if (out->script_pubkey->len >= sizeof(start) + BTC_HASH_LENGTH && memcmp(out->script_pubkey->str, start, sizeof(start)) == 0)
            return (const uint8_t*)out->script_pubkey->str + sizeof(start);
    }
    return NULL;
}

/* The transaction ids don't cover the witnesses, so a node could change or remove them. The coinbase has a hash
   of all of them. hashes is overwritten, it has room for one per transaction */
static bool check_witnesses(const btc_block* block, uint256* hashes)
{
    const btc_tx* coinbase = vector_idx(block->txs, 0);
    const uint8_t* commitment = find_witness_commitment(coinbase);
    bool any = false;
    for (size_t i = 0; i < block->txs->len && !any; i++)
        any = btc_tx_has_witness(vector_idx(block->txs, i));
    if (!any)
        return !commitment || block->header.timestamp < SEGWIT_ACTIVE_TIME;
    if (!commitment)
        return false;

    /* it depends on a value in the witness of the coinbase */
    const btc_tx_in* in = vector_idx(coinbase->vin, 0);
    if (!in->witness_stack || in->witness_stack->len != 1)
        return false;
    const cstring* reserved = vector_idx(in->witness_stack, 0);
    if (reserved->len != BTC_HASH_LENGTH)
        return false;

    memset(hashes[0], 0, sizeof(uint256));
    for (size_t i = 1; i < block->txs->len; i++) {
        cstring* s = cstr_new_sz(1024);
        btc_tx_serialize(s, vector_idx(block->txs, i), true);
        btc_hash((const uint8_t*)s->str, s->len, hashes[i]);
        cstr_free(s, true);
    }
    uint8_t data[2 * BTC_HASH_LENGTH];
    uint256 root, hash;
    if (!btc_merkle_root(hashes, block->txs->len, root))
        return false;
    memcpy(data, root, BTC_HASH_LENGTH);
    memcpy(data + BTC_HASH_LENGTH, reserved->str, BTC_HASH_LENGTH);
    btc_hash(data, sizeof(data), hash);
    return memcmp(hash, commitment, BTC_HASH_LENGTH) == 0;
}

static void free_tx(void* tx)
{
    btc_tx_free(tx);
}

btc_block* btc_block_deserialize(const uint8_t* data, size_t len)
{
    struct const_buffer buf = {data, len};
    btc_block_header header;
    uint32_t count;
    if (!data || !btc_block_header_deserialize(&header, &buf) || !deser_varlen(&count, &buf) ||
        count == 0 || count > buf.len / MIN_TX_SIZE)
        return NULL;

    btc_block* block = btc_calloc(1, sizeof(*block));
    block->header = header;
    btc_block_header_hash(&header, block->hash);
    block->txs = vector_new(count, free_tx);
    block->size = len;

    uint256* hashes = btc_malloc(count * sizeof(uint256));
    bool valid = true;
    for (uint32_t i = 0; i < count && valid; i++) {
        size_t size = 0;
        btc_tx* tx = btc_tx_new();
        vector_add(block->txs, tx);
        /* the first transaction creates the new coins, and no other one */
        valid = btc_tx_deserialize(buf.p, buf.len, tx, &size, true) && deser_skip(&buf, size) &&
                btc_tx_is_coinbase(tx) == (i == 0);
        if (valid)
            btc_tx_hash(tx, hashes[i]);
    }
    uint256 root;
    valid = valid && buf.len == 0 && btc_merkle_root(hashes, count, root) &&
            memcmp(root, header.merkle_root, sizeof(root)) == 0 && check_witnesses(block, hashes);
    btc_free(hashes);
    if (!valid) {
        btc_block_free(block);
        return NULL;
    }
    return block;
}

void btc_block_free(btc_block* block)
{
    if (!block)
        return;
    vector_free(block->txs, true);
    btc_free(block);
}

bool btc_block_get_height(const btc_block* block, uint32_t* height_out)
{
    const btc_tx* coinbase = vector_idx(block->txs, 0);
    const cstring* script = ((const btc_tx_in*)vector_idx(coinbase->vin, 0))->script_sig;
    if (block->header.version < 2 || script->len == 0)
        return false;

    /* the script starts with a number: one opcode up to 16, otherwise the size and then the bytes */
    const uint8_t* bytes = (const uint8_t*)script->str;
    if (bytes[0] >= OP_1 && bytes[0] <= OP_16) {
        *height_out = bytes[0] - OP_1 + 1;
        return true;
    }
    const size_t size = bytes[0];
    if (size == 0 || size > 4 || script->len < 1 + size || (bytes[size] & 0x80) != 0)
        return false; /* the highest bit would make it negative */
    uint32_t height = 0;
    for (size_t i = size; i > 0; i--)
        height = height << 8 | bytes[i];
    *height_out = height;
    return true;
}

/* =================================== */
/* REQUESTS */
/* =================================== */

static bool is_ready(const btc_node* node)
{
    return (node->state & NODE_CONNECTED) != 0 && (node->state & (NODE_ERRORED | NODE_MISSBEHAVED)) == 0 && node->version_handshake;
}

static bool is_finished(const btc_block_fetcher* fetcher)
{
    return fetcher->block || fetcher->not_found >= MAX_NOT_FOUND;
}

static void send_message(btc_node* node, const char* command, const void* payload, size_t len)
{
    cstring* msg = btc_p2p_message_new(node->nodegroup->chainparams->netmagic, command, payload, (uint32_t)len);
    btc_node_send(node, msg);
    cstr_free(msg, true);
}

static void request_block(btc_node* node, const uint256 hash)
{
    btc_p2p_inv_msg item;
    cstring* payload = cstr_new_sz(64);
    btc_p2p_msg_inv_init(&item, MSG_WITNESS_BLOCK, hash);
    ser_varlen(payload, 1);
    btc_p2p_msg_inv_ser(&item, payload);
    send_message(node, BTC_MSG_GETDATA, payload->str, payload->len);
    cstr_free(payload, true);
}

static void request_headers(btc_node* node, const uint256 last_hash)
{
    vector* locator = vector_new(1, NULL);
    cstring* payload = cstr_new_sz(128);
    vector_add(locator, (void*)last_hash);
    btc_p2p_msg_getheaders(locator, NULL, payload);
    send_message(node, BTC_MSG_GETHEADERS, payload->str, payload->len);
    cstr_free(payload, true);
    vector_free(locator, true);
}

/* Ask for the block, or for more headers if its hash is unknown. A node doesn't tell us if it has no such block.
   But it answers in the right order, so after the "pong" to this "ping" there won't be anything else */
static void send_request(btc_block_fetcher* fetcher, btc_node* node)
{
    fetcher->node = node;
    fetcher->request_time = time(NULL);
    if (fetcher->start)
        request_headers(node, fetcher->last_hash);
    else
        request_block(node, fetcher->hash);
    random_nonce(fetcher->ping_nonce, sizeof(fetcher->ping_nonce));
    send_message(node, BTC_MSG_PING, fetcher->ping_nonce, sizeof(fetcher->ping_nonce));
}

/* start again at the first checkpoint, the headers of the node before can be wrong */
static void restart_headers(btc_block_fetcher* fetcher)
{
    if (!fetcher->start)
        return;
    fetcher->last_height = fetcher->start->height;
    utils_uint256_sethex((char*)fetcher->start->hash, fetcher->last_hash);
}

static void ask_next_node(btc_block_fetcher* fetcher)
{
    if (is_finished(fetcher) || fetcher->node)
        return;
    restart_headers(fetcher);
    for (size_t i = 0; i < fetcher->nodegroup->nodes->len; i++) {
        btc_node* node = vector_idx(fetcher->nodegroup->nodes, i);
        if (is_ready(node)) {
            send_request(fetcher, node);
            return;
        }
    }
}

/* The node is useless for us, state is the reason. This calls on_state_changed, which asks the next one */
static void replace_node(btc_block_fetcher* fetcher, uint32_t state, const char* reason)
{
    btc_node* node = fetcher->node;
    fetcher->nodegroup->log_write_cb("Node %d: %s\n", node->nodeid, reason);
    node->state |= state;
    btc_node_connection_state_changed(node);
}

static void node_has_nothing(btc_block_fetcher* fetcher)
{
    fetcher->not_found++;
    if (is_finished(fetcher))
        btc_node_group_shutdown(fetcher->nodegroup);
    else
        replace_node(fetcher, NODE_ERRORED, "doesn't have the block");
}

/* =================================== */
/* ANSWERS */
/* =================================== */

/* returns NULL, or what is wrong */
static const char* read_headers(btc_block_fetcher* fetcher, struct const_buffer* buf, uint32_t* count_out)
{
    /* each header has 80 bytes, and the amount of transactions, which is always 0 */
    if (!deser_varlen(count_out, buf) || *count_out > MAX_HEADERS_RESULTS || buf->len != *count_out * (BLOCK_HEADER_SIZE + 1))
        return "invalid headers message";
    for (uint32_t i = 0; i < *count_out; i++) {
        btc_block_header header;
        btc_block_header_deserialize(&header, buf);
        deser_skip(buf, 1);
        if (memcmp(header.prev_block, fetcher->last_hash, sizeof(uint256)) != 0)
            return "its headers don't follow the checkpoint";
        btc_block_header_hash(&header, fetcher->last_hash);
        fetcher->last_height++;
        if (fetcher->last_height == fetcher->height)
            memcpy(fetcher->hash, fetcher->last_hash, sizeof(uint256));
        if (fetcher->last_height == fetcher->end->height) {
            uint256 expected;
            utils_uint256_sethex((char*)fetcher->end->hash, expected);
            if (memcmp(expected, fetcher->last_hash, sizeof(expected)) != 0)
                return "its headers don't lead to the next checkpoint";
            /* each header contains the hash of the one before, so all of them are right */
            fetcher->start = NULL;
            break;
        }
    }
    return NULL;
}

static void handle_headers(btc_block_fetcher* fetcher, struct const_buffer* buf)
{
    uint32_t count;
    const char* error = read_headers(fetcher, buf, &count);
    if (error) {
        replace_node(fetcher, NODE_MISSBEHAVED, error);
        return;
    }
    if (count == 0) {
        node_has_nothing(fetcher);
        return;
    }
    fetcher->nodegroup->log_write_cb("Headers up to height %" PRIu32 "\n", fetcher->last_height);
    send_request(fetcher, fetcher->node);
}

static void handle_block(btc_block_fetcher* fetcher, const struct const_buffer* buf)
{
    /* Nodes also send new blocks without a request. Check the hash first, it is much faster than the rest */
    uint256 hash;
    if (buf->len < BLOCK_HEADER_SIZE) {
        replace_node(fetcher, NODE_MISSBEHAVED, "invalid block message");
        return;
    }
    btc_hash(buf->p, BLOCK_HEADER_SIZE, hash);
    if (memcmp(hash, fetcher->hash, sizeof(hash)) != 0)
        return;

    fetcher->block = btc_block_deserialize(buf->p, buf->len);
    if (fetcher->block)
        btc_node_group_shutdown(fetcher->nodegroup);
    else
        replace_node(fetcher, NODE_MISSBEHAVED, "the transactions of the block don't match its header");
}

static void on_message(btc_node* node, btc_p2p_msg_hdr* hdr, struct const_buffer* buf)
{
    btc_block_fetcher* fetcher = node->nodegroup->ctx;
    if (is_finished(fetcher) || fetcher->node != node)
        return;
    if (fetcher->start && strcmp(hdr->command, BTC_MSG_HEADERS) == 0)
        handle_headers(fetcher, buf);
    else if (!fetcher->start && strcmp(hdr->command, BTC_MSG_BLOCK) == 0)
        handle_block(fetcher, buf);
    else if (strcmp(hdr->command, BTC_MSG_PONG) == 0 && buf->len == sizeof(fetcher->ping_nonce) &&
             memcmp(buf->p, fetcher->ping_nonce, sizeof(fetcher->ping_nonce)) == 0)
        node_has_nothing(fetcher);
}

static void on_handshake_done(btc_node* node)
{
    ask_next_node(node->nodegroup->ctx);
}

static void on_state_changed(btc_node* node)
{
    btc_block_fetcher* fetcher = node->nodegroup->ctx;
    if (fetcher->node == node && !is_ready(node))
        fetcher->node = NULL;
    ask_next_node(fetcher);
}

static bool on_timer(btc_node* node, uint64_t* now)
{
    btc_block_fetcher* fetcher = node->nodegroup->ctx;
    if (!is_finished(fetcher) && fetcher->node == node && fetcher->request_time + MAX_RESPONSE_TIME_S < *now)
        replace_node(fetcher, NODE_ERRORED | NODE_TIMEOUT, "no answer in time");
    return true;
}

static bool should_connect_more(btc_node* node)
{
    return !is_finished(node->nodegroup->ctx);
}

/* =================================== */
/* INTERFACE */
/* =================================== */

btc_block_fetcher* btc_block_fetcher_new(const btc_chainparams* chain, bool debug)
{
    btc_node_group* group = btc_node_group_new(chain);
    if (!group)
        return NULL;
    btc_block_fetcher* fetcher = btc_calloc(1, sizeof(*fetcher));
    fetcher->nodegroup = group;
    group->ctx = fetcher;
    group->postcmd_cb = on_message;
    group->handshake_done_cb = on_handshake_done;
    group->node_connection_state_changed_cb = on_state_changed;
    group->should_connect_to_more_nodes_cb = should_connect_more;
    group->periodic_timer_cb = on_timer;
    if (debug)
        group->log_write_cb = net_write_log_printf;
    return fetcher;
}

void btc_block_fetcher_free(btc_block_fetcher* fetcher)
{
    if (!fetcher)
        return;
    btc_node_group_free(fetcher->nodegroup);
    btc_block_free(fetcher->block);
    btc_free(fetcher);
}

void btc_block_fetcher_set_hash(btc_block_fetcher* fetcher, const uint256 hash)
{
    memcpy(fetcher->hash, hash, sizeof(uint256));
    fetcher->start = NULL;
}

bool btc_block_fetcher_set_height(btc_block_fetcher* fetcher, const btc_checkpoint* start, const btc_checkpoint* end, uint32_t height)
{
    if (height < start->height || height > end->height)
        return false;
    if (height == start->height || height == end->height) {
        utils_uint256_sethex((char*)(height == start->height ? start : end)->hash, fetcher->hash);
        fetcher->start = NULL;
        return true;
    }
    fetcher->height = height;
    fetcher->start = start;
    fetcher->end = end;
    return true;
}

bool btc_find_checkpoints(const btc_chainparams* chain, uint32_t height, const btc_checkpoint** start_out, const btc_checkpoint** end_out)
{
    if (memcmp(chain->genesisblockhash, btc_chainparams_main.genesisblockhash, BTC_HASH_LENGTH) != 0)
        return false;
    /* the first one is the genesis block */
    for (size_t i = 1; i < sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]); i++) {
        if (height <= btc_mainnet_checkpoint_array[i].height) {
            *start_out = &btc_mainnet_checkpoint_array[i - 1];
            *end_out = &btc_mainnet_checkpoint_array[i];
            return true;
        }
    }
    return false;
}

enum btc_fetch_result btc_block_fetcher_run(btc_block_fetcher* fetcher)
{
    btc_node_group_connect_next_nodes(fetcher->nodegroup);
    btc_node_group_event_loop(fetcher->nodegroup);
    if (fetcher->block)
        return BTC_FETCH_OK;
    return fetcher->not_found > 0 ? BTC_FETCH_NOT_FOUND : BTC_FETCH_NO_NODES;
}
