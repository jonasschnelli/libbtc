/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/netblock.h>

#include <stdio.h>
#include <string.h>
#include <time.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>

#include <btc/hash.h>
#include <btc/memory.h>
#include <btc/protocol.h>
#include <btc/serialize.h>
#include <btc/tx.h>
#include <btc/utils.h>
#include <btc/validation.h>

#include "alloc_count.h"
#include "p2p_test_peer.h"
#include "test_chain.h"
#include "utest.h"

/* =================================== */
/* BLOCKS */
/* =================================== */

#define OLD_TIME 1400000000 /* before SegWit */
#define NEW_TIME 1600000000

static bool is_valid(const cstring* raw)
{
    btc_block* block = btc_block_deserialize((const uint8_t*)raw->str, raw->len);
    btc_block_free(block);
    return block != NULL;
}

void test_block_deserialize(void)
{
    btc_block_header genesis;
    test_genesis_header(&btc_chainparams_regtest, &genesis);
    test_block* expected = test_block_new(&genesis, OLD_TIME, 7, 3);
    cstring* raw = expected->raw;

    alloc_count_start();
    btc_block* block = btc_block_deserialize((const uint8_t*)raw->str, raw->len);
    u_assert_int_eq(block != NULL, true);
    u_assert_mem_eq(block->hash, expected->hash, sizeof(uint256));
    u_assert_mem_eq(block->header.merkle_root, expected->header.merkle_root, sizeof(uint256));
    u_assert_uint32_eq(block->header.timestamp, OLD_TIME);
    u_assert_int_eq((int)block->size, (int)raw->len);
    u_assert_int_eq((int)block->txs->len, 3);
    for (size_t i = 0; i < 3; i++) {
        const btc_tx* tx = vector_idx(block->txs, i);
        u_assert_int_eq((int)((const btc_tx_out*)vector_idx(tx->vout, 0))->value, (int)(7000 + i));
    }
    btc_block_free(block);
    btc_block_free(NULL);

    /* no other bytes are accepted: either the hash changes, or the transactions don't match */
    int wrong = 0;
    for (size_t i = 0; i < raw->len; i++) {
        raw->str[i] ^= 1;
        block = btc_block_deserialize((const uint8_t*)raw->str, raw->len);
        wrong += block && memcmp(block->hash, expected->hash, sizeof(uint256)) == 0;
        btc_block_free(block);
        raw->str[i] ^= 1;
        block = btc_block_deserialize((const uint8_t*)raw->str, i); /* incomplete */
        wrong += block != NULL;
        btc_block_free(block);
    }
    const long in_use = alloc_count_in_use();
    alloc_count_stop();
    u_assert_int_eq(wrong, 0);
    u_assert_int_eq((int)in_use, 0);
    u_assert_int_eq(btc_block_deserialize(NULL, 0) == NULL, true);
    cstr_append_buf(raw, "", 1); /* one byte too many */
    u_assert_int_eq(is_valid(raw), false);
    test_block_free(expected);

    /* the first transaction, and no other one, is a coinbase */
    btc_tx* txs[2] = {test_tx_new(1, 1), test_tx_new(1, 0)};
    test_block* odd = test_block_new(&genesis, OLD_TIME, 1, 2);
    test_block_finish(odd, txs);
    u_assert_int_eq(is_valid(odd->raw), false);
    btc_tx* txs2[2] = {txs[1], txs[1]};
    test_block_finish(odd, txs2);
    u_assert_int_eq(is_valid(odd->raw), false);
    test_block_free(odd);
    btc_tx_free(txs[0]);
    btc_tx_free(txs[1]);
}

static void add_witness(btc_tx* tx, const void* data, size_t len)
{
    btc_tx_in* in = vector_idx(tx->vin, 0);
    if (!in->witness_stack)
        in->witness_stack = vector_new(1, btc_free);
    vector_add(in->witness_stack, cstr_new_buf(data, len));
}

/* the output of a coinbase with a hash of the witnesses. The hash of the coinbase counts as zero */
static void add_commitment(btc_tx* coinbase, const btc_tx* other, const uint8_t* reserved)
{
    uint256 hashes[2] = {{0}};
    uint8_t data[64];
    uint8_t script[38] = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
    cstring* s = cstr_new_sz(100);
    btc_tx_serialize(s, other, true);
    btc_hash((const uint8_t*)s->str, s->len, hashes[1]);
    cstr_free(s, true);
    memcpy(data, hashes, sizeof(data));
    btc_hash(data, sizeof(data), hashes[0]);
    memcpy(data, hashes[0], 32);
    memcpy(data + 32, reserved, 32);
    btc_hash(data, sizeof(data), hashes[0]);
    memcpy(script + 6, hashes[0], 32);
    btc_tx_out* out = btc_tx_out_new();
    out->script_pubkey = cstr_new_buf(script, sizeof(script));
    vector_add(coinbase->vout, out);
}

void test_block_witnesses(void)
{
    enum {
        VALID,
        NO_WITNESSES,          /* the node has removed all of them */
        NO_WITNESSES_BUT_OLD,  /* before the activation, some miners already had the commitment */
        CHANGED_WITNESS,
        NO_COMMITMENT,
        NO_RESERVED_VALUE,
        SHORT_RESERVED_VALUE,
        TWO_RESERVED_VALUES,
        OLDER_COMMITMENT_IS_WRONG, /* only the last one counts */
        LAST_COMMITMENT_IS_WRONG,
        CASES
    };
    static const bool valid[CASES] = {
        [VALID] = true, [NO_WITNESSES_BUT_OLD] = true, [OLDER_COMMITMENT_IS_WRONG] = true};
    static const uint8_t reserved[32] = {1, 2, 3};
    static const uint8_t zeros[32] = {0};
    btc_block_header genesis;
    test_genesis_header(&btc_chainparams_regtest, &genesis);

    for (int i = 0; i < CASES; i++) {
        test_block* block = test_block_new(&genesis, i == NO_WITNESSES_BUT_OLD ? OLD_TIME : NEW_TIME, 1, 2);
        btc_tx* txs[2] = {test_tx_new(1, 0), test_tx_new(1, 1)};
        const bool any = i != NO_WITNESSES && i != NO_WITNESSES_BUT_OLD;
        if (any)
            add_witness(txs[1], "signature", 9);
        if (i == OLDER_COMMITMENT_IS_WRONG)
            add_commitment(txs[0], txs[1], zeros);
        if (i != NO_COMMITMENT)
            add_commitment(txs[0], txs[1], reserved);
        if (i == LAST_COMMITMENT_IS_WRONG)
            add_commitment(txs[0], txs[1], zeros);
        if (any && i != NO_RESERVED_VALUE)
            add_witness(txs[0], reserved, i == SHORT_RESERVED_VALUE ? 31 : 32);
        if (i == TWO_RESERVED_VALUES)
            add_witness(txs[0], reserved, 32);
        if (i == CHANGED_WITNESS)
            ((cstring*)vector_idx(((btc_tx_in*)vector_idx(txs[1]->vin, 0))->witness_stack, 0))->str[0]++;
        test_block_finish(block, txs);
        if (is_valid(block->raw) != valid[i])
            u_assert_int_eq(i, -1); /* prints the number of the case */
        test_block_free(block);
        btc_tx_free(txs[0]);
        btc_tx_free(txs[1]);
    }
}

void test_block_height(void)
{
    static const struct {
        const char* script;
        size_t len;
        int32_t version;
        bool ok;
        uint32_t height;
    } tests[] = {
        {"\x03\xa0\x5a\x07\x04", 5, 0x20000000, true, 481952},
        {"\x03\xa0\x5a\x07", 4, 2, true, 481952},
        {"\x03\xa0\x5a\x07", 4, 1, false, 0}, /* version 1 has no height */
        {"\x51\x00", 2, 4, true, 1},
        {"\x60", 1, 4, true, 16},
        {"\x01\x11", 2, 4, true, 17},
        {"\x02\x80\x00", 3, 4, true, 128},
        {"\x01\x80", 2, 4, false, 0}, /* negative */
        {"\x04\xff\xff\xff\x7f", 5, 4, true, 0x7fffffff},
        {"\x05\x01\x01\x01\x01\x01", 6, 4, false, 0},
        {"\x03\xa0\x5a", 3, 4, false, 0}, /* incomplete */
        {"\x00", 1, 4, false, 0},
        {"\x61", 1, 4, false, 0},
        {"", 0, 4, false, 0},
    };
    btc_block_header genesis;
    test_genesis_header(&btc_chainparams_regtest, &genesis);
    test_block* raw = test_block_new(&genesis, OLD_TIME, 1, 1);
    btc_block* block = btc_block_deserialize((const uint8_t*)raw->raw->str, raw->raw->len);
    btc_tx_in* in = vector_idx(((btc_tx*)vector_idx(block->txs, 0))->vin, 0);
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        uint32_t height = 0;
        cstr_free(in->script_sig, true);
        in->script_sig = cstr_new_buf(tests[i].script, tests[i].len);
        block->header.version = tests[i].version;
        u_assert_int_eq(btc_block_get_height(block, &height), tests[i].ok);
        u_assert_uint32_eq(height, tests[i].height);
    }
    btc_block_free(block);
    test_block_free(raw);
}

/* =================================== */
/* DOWNLOAD, NODES WITHOUT SOCKETS */
/* =================================== */

#define BLOCKS 30
#define MAX_NODES 4

typedef struct {
    btc_block_fetcher* fetcher;
    test_block* chain[BLOCKS + 1]; /* [0] is NULL, it would be the genesis block */
    char hex[2][65];
    btc_checkpoint checkpoint[2]; /* the genesis block and the last block */

    btc_node* node[MAX_NODES];
    struct bufferevent* other_end[MAX_NODES];
    int node_count;
    cstring* payload; /* of the last message */
    uint8_t nonce[8]; /* of the last ping */
    int wrong;
} world;

static void hash_to_hex(const uint256 hash, char* hex)
{
    utils_bin_to_hex(hash, 32, hex);
    utils_reverse_hex(hex, 64);
}

static void world_start(world* w)
{
    btc_block_header genesis;
    memset(w, 0, sizeof(*w));
    test_genesis_header(&btc_chainparams_regtest, &genesis);
    for (uint32_t i = 1; i <= BLOCKS; i++)
        w->chain[i] = test_block_new(i > 1 ? &w->chain[i - 1]->header : &genesis, OLD_TIME + i * 600, i, i % 3 + 1);
    hash_to_hex(btc_chainparams_regtest.genesisblockhash, w->hex[0]);
    hash_to_hex(w->chain[BLOCKS]->hash, w->hex[1]);
    w->checkpoint[0].hash = w->hex[0];
    w->checkpoint[1].hash = w->hex[1];
    w->checkpoint[1].height = BLOCKS;
    w->payload = cstr_new_sz(100);
    w->fetcher = btc_block_fetcher_new(&btc_chainparams_regtest, false);
}

static void world_stop(world* w)
{
    for (int i = 0; i < w->node_count; i++)
        bufferevent_free(w->other_end[i]);
    btc_block_fetcher_free(w->fetcher);
    for (int i = 1; i <= BLOCKS; i++)
        test_block_free(w->chain[i]);
    cstr_free(w->payload, true);
}

static void receive(world* w, int node, const char* command, const void* data, size_t len)
{
    cstring* msg = btc_p2p_message_new(btc_chainparams_regtest.netmagic, command, data, (uint32_t)len);
    btc_node_receive(w->node[node], msg->str, msg->len);
    cstr_free(msg, true);
}

/* true if the next message of the client to this node has this command. "" means that there is none */
static bool sent(world* w, int node, const char* command)
{
    struct evbuffer* input = bufferevent_get_input(w->other_end[node]);
    event_base_loop(w->fetcher->nodegroup->event_base, EVLOOP_NONBLOCK);
    uint8_t raw[BTC_P2P_HDRSZ];
    struct const_buffer buf = {raw, sizeof(raw)};
    btc_p2p_msg_hdr hdr;
    if (evbuffer_remove(input, raw, sizeof(raw)) != (int)sizeof(raw))
        return command[0] == 0;
    btc_p2p_deser_msghdr(&hdr, &buf);
    cstr_resize(w->payload, hdr.data_len);
    evbuffer_remove(input, w->payload->str, hdr.data_len);
    return strcmp(hdr.command, command) == 0;
}

/* every request is followed by a ping */
static bool sent_ping(world* w, int node)
{
    if (!sent(w, node, BTC_MSG_PING) || w->payload->len != sizeof(w->nonce))
        return false;
    memcpy(w->nonce, w->payload->str, sizeof(w->nonce));
    return true;
}

static bool asks_for_block(world* w, int node, const uint256 hash)
{
    static const uint8_t start[5] = {1, 2, 0, 0, 0x40}; /* one block with its witnesses */
    return sent(w, node, BTC_MSG_GETDATA) && w->payload->len == 37 && memcmp(w->payload->str, start, sizeof(start)) == 0 &&
           memcmp(w->payload->str + 5, hash, sizeof(uint256)) == 0 && sent_ping(w, node);
}

/* only for the headers after this block */
static bool asks_for_headers(world* w, int node, const uint256 last)
{
    static const uint8_t none[32] = {0};
    return sent(w, node, BTC_MSG_GETHEADERS) && w->payload->len == 4 + 1 + 32 + 32 && w->payload->str[4] == 1 &&
           memcmp(w->payload->str + 5, last, sizeof(uint256)) == 0 && memcmp(w->payload->str + 37, none, sizeof(none)) == 0 &&
           sent_ping(w, node);
}

static int add_node(world* w)
{
    struct bufferevent* pair[2];
    const int id = w->node_count++;
    bufferevent_pair_new(w->fetcher->nodegroup->event_base, BEV_OPT_CLOSE_ON_FREE, pair);
    btc_node* node = btc_node_new();
    btc_node_group_add_node(w->fetcher->nodegroup, node);
    node->event_bev = pair[0];
    node->state = NODE_CONNECTED;
    w->node[id] = node;
    w->other_end[id] = pair[1];
    bufferevent_enable(pair[0], EV_READ | EV_WRITE);
    bufferevent_enable(pair[1], EV_READ | EV_WRITE);

    btc_p2p_version_msg version;
    btc_p2p_msg_version_init(&version, NULL, NULL, "peer", true);
    version.services = BTC_NODE_NETWORK;
    cstring* payload = cstr_new_sz(200);
    btc_p2p_msg_version_ser(&version, payload);
    receive(w, id, BTC_MSG_VERSION, payload->str, payload->len);
    cstr_free(payload, true);
    receive(w, id, BTC_MSG_VERACK, NULL, 0);
    w->wrong += !sent(w, id, BTC_MSG_VERACK);
    return id;
}

static void receive_block(world* w, int node, const test_block* block)
{
    receive(w, node, BTC_MSG_BLOCK, block->raw->str, block->raw->len);
}

static void receive_headers(world* w, int node, int first, int last)
{
    cstring* payload = cstr_new_sz(1000);
    ser_varlen(payload, (uint32_t)(last - first + 1));
    for (int i = first; i <= last; i++) {
        btc_block_header_serialize(payload, &w->chain[i]->header);
        ser_varlen(payload, 0);
    }
    receive(w, node, BTC_MSG_HEADERS, payload->str, payload->len);
    cstr_free(payload, true);
}

static bool is_connected(const world* w, int node)
{
    return (w->node[node]->state & NODE_CONNECTED) != 0;
}

static bool has_block(const world* w, int height)
{
    return w->fetcher->block && memcmp(w->fetcher->block->hash, w->chain[height]->hash, sizeof(uint256)) == 0;
}

void test_fetch_by_hash(void)
{
    world w;
    world_start(&w);
    btc_block_fetcher_set_hash(w.fetcher, w.chain[5]->hash);
    const int bad = add_node(&w);
    const int good = add_node(&w);
    u_assert_int_eq(asks_for_block(&w, bad, w.chain[5]->hash), true);
    u_assert_int_eq(sent(&w, good, ""), true); /* one at a time */

    /* a different block isn't an answer, but nodes announce new ones like this */
    receive_block(&w, bad, w.chain[6]);
    receive_block(&w, good, w.chain[5]);
    receive_headers(&w, bad, 1, 3);
    u_assert_int_eq(w.fetcher->block == NULL, true);
    u_assert_int_eq(is_connected(&w, bad) && is_connected(&w, good), true);

    /* the right header with the wrong transactions */
    cstring* wrong = cstr_new_buf(w.chain[5]->raw->str, 80);
    cstr_append_buf(wrong, w.chain[8]->raw->str + 80, w.chain[8]->raw->len - 80);
    receive(&w, bad, BTC_MSG_BLOCK, wrong->str, wrong->len);
    cstr_free(wrong, true);
    u_assert_int_eq((w.node[bad]->state & NODE_MISSBEHAVED) != 0 && !is_connected(&w, bad), true);
    u_assert_int_eq(w.fetcher->block == NULL, true);

    u_assert_int_eq(asks_for_block(&w, good, w.chain[5]->hash), true);
    receive_block(&w, good, w.chain[5]);
    u_assert_int_eq(has_block(&w, 5), true);
    u_assert_int_eq(is_connected(&w, good), false); /* this ends the event loop */
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);

    /* a message that is too short to be a block */
    world_start(&w);
    btc_block_fetcher_set_hash(w.fetcher, w.chain[5]->hash);
    add_node(&w);
    receive(&w, 0, BTC_MSG_BLOCK, w.chain[5]->raw->str, 79);
    u_assert_int_eq((w.node[0]->state & NODE_MISSBEHAVED) != 0, true);
    world_stop(&w);
}

void test_fetch_by_height(void)
{
    world w;
    for (int height = 1; height < BLOCKS; height += 7) {
        world_start(&w);
        u_assert_int_eq(btc_block_fetcher_set_height(w.fetcher, &w.checkpoint[0], &w.checkpoint[1], (uint32_t)height), true);
        add_node(&w);
        u_assert_int_eq(asks_for_headers(&w, 0, btc_chainparams_regtest.genesisblockhash), true);
        receive_headers(&w, 0, 1, 12);
        u_assert_int_eq(asks_for_headers(&w, 0, w.chain[12]->hash), true);
        /* only the last header proves that the others are right, and the block isn't accepted before */
        receive_block(&w, 0, w.chain[height]);
        receive_headers(&w, 0, 13, BLOCKS - 1);
        u_assert_int_eq(asks_for_headers(&w, 0, w.chain[BLOCKS - 1]->hash), true);
        u_assert_int_eq(w.fetcher->block == NULL, true);
        receive_headers(&w, 0, BLOCKS, BLOCKS);
        u_assert_int_eq(asks_for_block(&w, 0, w.chain[height]->hash), true);
        receive_block(&w, 0, w.chain[height]);
        u_assert_int_eq(has_block(&w, height), true);
        u_assert_int_eq(w.wrong, 0);
        world_stop(&w);
    }

    /* no headers are necessary for a checkpoint. More headers than necessary are no problem */
    world_start(&w);
    u_assert_int_eq(btc_block_fetcher_set_height(w.fetcher, &w.checkpoint[0], &w.checkpoint[1], BLOCKS), true);
    add_node(&w);
    u_assert_int_eq(asks_for_block(&w, 0, w.chain[BLOCKS]->hash), true);
    world_stop(&w);
    world_start(&w);
    hash_to_hex(w.chain[20]->hash, w.hex[1]);
    w.checkpoint[1].height = 20;
    u_assert_int_eq(btc_block_fetcher_set_height(w.fetcher, &w.checkpoint[0], &w.checkpoint[1], 0), true);
    u_assert_mem_eq(w.fetcher->hash, btc_chainparams_regtest.genesisblockhash, sizeof(uint256));
    u_assert_int_eq(btc_block_fetcher_set_height(w.fetcher, &w.checkpoint[0], &w.checkpoint[1], 21), false);
    u_assert_int_eq(btc_block_fetcher_set_height(w.fetcher, &w.checkpoint[1], &w.checkpoint[1], 19), false);
    u_assert_int_eq(btc_block_fetcher_set_height(w.fetcher, &w.checkpoint[0], &w.checkpoint[1], 19), true);
    add_node(&w);
    u_assert_int_eq(asks_for_headers(&w, 0, btc_chainparams_regtest.genesisblockhash), true);
    receive_headers(&w, 0, 1, BLOCKS);
    u_assert_int_eq(asks_for_block(&w, 0, w.chain[19]->hash), true);
    world_stop(&w);
}

void test_fetch_wrong_headers(void)
{
    world w;
    world_start(&w);
    btc_block_fetcher_set_height(w.fetcher, &w.checkpoint[0], &w.checkpoint[1], 5);
    for (int i = 0; i < MAX_NODES; i++)
        add_node(&w);
    u_assert_int_eq(asks_for_headers(&w, 0, btc_chainparams_regtest.genesisblockhash), true);

    /* a chain with a gap */
    receive_headers(&w, 0, 1, 3);
    u_assert_int_eq(asks_for_headers(&w, 0, w.chain[3]->hash), true);
    receive_headers(&w, 0, 5, 9);
    u_assert_int_eq((w.node[0]->state & NODE_MISSBEHAVED) != 0, true);

    /* A different chain with valid proofs of work, but it doesn't contain the checkpoint. The next node starts
       from the beginning */
    u_assert_int_eq(asks_for_headers(&w, 1, btc_chainparams_regtest.genesisblockhash), true);
    cstring* payload = cstr_new_sz(100);
    btc_block_header header;
    test_genesis_header(&btc_chainparams_regtest, &header);
    ser_varlen(payload, BLOCKS);
    for (uint32_t i = 1; i <= BLOCKS; i++) {
        uint256 hash;
        btc_block_header next;
        test_next_header(&header, 1000 + i, &next, hash);
        header = next;
        btc_block_header_serialize(payload, &header);
        ser_varlen(payload, 0);
    }
    receive(&w, 1, BTC_MSG_HEADERS, payload->str, payload->len);
    u_assert_int_eq((w.node[1]->state & NODE_MISSBEHAVED) != 0, true);

    /* a message with a wrong size */
    u_assert_int_eq(asks_for_headers(&w, 2, btc_chainparams_regtest.genesisblockhash), true);
    receive(&w, 2, BTC_MSG_HEADERS, payload->str, payload->len - 1);
    cstr_free(payload, true);
    u_assert_int_eq((w.node[2]->state & NODE_MISSBEHAVED) != 0, true);

    /* nothing of this has an influence on the result */
    u_assert_int_eq(asks_for_headers(&w, 3, btc_chainparams_regtest.genesisblockhash), true);
    receive_headers(&w, 3, 1, BLOCKS);
    u_assert_int_eq(asks_for_block(&w, 3, w.chain[5]->hash), true);
    u_assert_int_eq(w.fetcher->not_found, 0);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}

void test_fetch_not_found(void)
{
    world w;
    world_start(&w);
    btc_block_fetcher_set_hash(w.fetcher, w.chain[5]->hash);
    for (int i = 0; i < MAX_NODES; i++)
        add_node(&w);
    for (int i = 0; i < 3; i++) {
        static const uint8_t other[8] = {0};
        u_assert_int_eq(asks_for_block(&w, i, w.chain[5]->hash), true);
        /* only the answer to our ping counts */
        receive(&w, i, BTC_MSG_PONG, other, sizeof(other));
        receive(&w, i, BTC_MSG_PONG, w.nonce, sizeof(w.nonce) - 1);
        receive(&w, i, BTC_MSG_PONG, NULL, 0);
        receive(&w, (i + 1) % MAX_NODES, BTC_MSG_PONG, w.nonce, sizeof(w.nonce));
        u_assert_int_eq(is_connected(&w, i), true);
        u_assert_int_eq(w.fetcher->not_found, i);
        receive(&w, i, BTC_MSG_PONG, w.nonce, sizeof(w.nonce));
        u_assert_int_eq(is_connected(&w, i), false);
        u_assert_int_eq(w.fetcher->not_found, i + 1);
    }
    /* three are enough */
    u_assert_int_eq(is_connected(&w, 3), false);
    u_assert_int_eq(btc_block_fetcher_run(w.fetcher), BTC_FETCH_NOT_FOUND);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);

    /* a node without the checkpoint, and an old pong that comes after the answer */
    world_start(&w);
    btc_block_fetcher_set_height(w.fetcher, &w.checkpoint[0], &w.checkpoint[1], 5);
    add_node(&w);
    u_assert_int_eq(asks_for_headers(&w, 0, btc_chainparams_regtest.genesisblockhash), true);
    uint8_t old_nonce[8];
    memcpy(old_nonce, w.nonce, sizeof(old_nonce));
    receive_headers(&w, 0, 1, 3);
    receive(&w, 0, BTC_MSG_PONG, old_nonce, sizeof(old_nonce));
    u_assert_int_eq(w.fetcher->not_found, 0);
    receive_headers(&w, 0, 1, 0); /* empty */
    u_assert_int_eq(w.fetcher->not_found, 1);
    u_assert_int_eq(is_connected(&w, 0), false);
    u_assert_int_eq(btc_block_fetcher_run(w.fetcher), BTC_FETCH_NOT_FOUND);
    world_stop(&w);
}

void test_fetch_timeout(void)
{
    world w;
    world_start(&w);
    btc_block_fetcher_set_hash(w.fetcher, w.chain[5]->hash);
    add_node(&w);
    add_node(&w);
    u_assert_int_eq(asks_for_block(&w, 0, w.chain[5]->hash), true);
    uint64_t now = w.fetcher->request_time + 120;
    w.fetcher->nodegroup->periodic_timer_cb(w.node[0], &now);
    u_assert_int_eq(is_connected(&w, 0), true);
    now++;
    w.fetcher->nodegroup->periodic_timer_cb(w.node[1], &now); /* wasn't asked */
    u_assert_int_eq(is_connected(&w, 0) && is_connected(&w, 1), true);
    w.fetcher->nodegroup->periodic_timer_cb(w.node[0], &now);
    u_assert_int_eq((w.node[0]->state & NODE_TIMEOUT) != 0 && !is_connected(&w, 0), true);
    u_assert_int_eq(asks_for_block(&w, 1, w.chain[5]->hash), true);

    /* the other side closes the connection */
    w.node[1]->state = NODE_ERRORED | NODE_DISCONNECTED_FROM_REMOTE_PEER;
    btc_node_connection_state_changed(w.node[1]);
    u_assert_int_eq(w.fetcher->node == NULL, true);
    u_assert_int_eq(btc_block_fetcher_run(w.fetcher), BTC_FETCH_NO_NODES);
    const int late = add_node(&w);
    u_assert_int_eq(asks_for_block(&w, late, w.chain[5]->hash), true);
    u_assert_int_eq(w.wrong, 0);
    world_stop(&w);
}

/* with a real connection. This peer only knows headers, so it can't have the block */
void test_fetch_connection(void)
{
    btc_block_fetcher* fetcher = btc_block_fetcher_new(&btc_chainparams_regtest, true);
    test_peer* peer = test_peer_new(fetcher->nodegroup->event_base, &btc_chainparams_regtest);
    u_assert_int_eq(peer != NULL, true);
    btc_node_group_add_peers_by_ip_or_seed(fetcher->nodegroup, peer->ipport);
    btc_block_fetcher_set_hash(fetcher, btc_chainparams_regtest.genesisblockhash);
    struct timeval timeout = {3, 0}; /* the peer doesn't answer pings */
    event_base_loopexit(fetcher->nodegroup->event_base, &timeout);
    const enum btc_fetch_result result = btc_block_fetcher_run(fetcher);
    const bool was_asked = fetcher->node != NULL;
    test_peer_free(peer);
    btc_block_fetcher_free(fetcher);
    btc_block_fetcher_free(NULL);
    u_assert_int_eq(result, BTC_FETCH_NO_NODES);
    u_assert_int_eq(was_asked, true);
}

void test_fetch_checkpoints(void)
{
    const size_t count = sizeof(btc_mainnet_checkpoint_array) / sizeof(btc_mainnet_checkpoint_array[0]);
    const btc_checkpoint* all = btc_mainnet_checkpoint_array;
    const btc_checkpoint *start, *end;
    for (size_t i = 1; i < count; i++) {
        const uint32_t heights[] = {all[i - 1].height + 1, all[i].height - 1, all[i].height};
        for (int j = 0; j < 3; j++) {
            u_assert_int_eq(btc_find_checkpoints(&btc_chainparams_main, heights[j], &start, &end), true);
            u_assert_int_eq(start == &all[i - 1] && end == &all[i], true);
        }
    }
    u_assert_int_eq(btc_find_checkpoints(&btc_chainparams_main, 0, &start, &end), true);
    u_assert_int_eq(start == &all[0] && end == &all[1], true);
    u_assert_int_eq(btc_find_checkpoints(&btc_chainparams_main, all[count - 1].height + 1, &start, &end), false);
    u_assert_int_eq(btc_find_checkpoints(&btc_chainparams_regtest, 5, &start, &end), false);
    u_assert_int_eq(btc_find_checkpoints(&btc_chainparams_test, 5, &start, &end), false);
}
