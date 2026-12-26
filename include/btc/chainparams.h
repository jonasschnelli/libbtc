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

//! @file
//! @ingroup blocks
//! The networks: main network, testnet3 and regtest. Many functions need one of them, to know the format of addresses and
//! keys.

#ifndef __LIBBTC_CHAINPARAMS_H__
#define __LIBBTC_CHAINPARAMS_H__

#include "btc.h"

LIBBTC_BEGIN_DECL

//! The name of a server that knows addresses of nodes.
typedef struct btc_dns_seed_ {
    char domain[256]; //!< empty if this one isn't used
} btc_dns_seed;

//! What is different between the networks.
typedef struct btc_chainparams_ {
    char chainname[32];               //!< `main`, `testnet3` or `regtest`
    uint8_t b58prefix_pubkey_address; //!< first byte of a P2PKH address
    uint8_t b58prefix_script_address; //!< first byte of a P2SH address
    const char bech32_hrp[5];         //!< the start of a SegWit address: `bc`, `tb` or `bcrt`
    uint8_t b58prefix_secret_address; //!< first byte of a private key (WIF)
    uint32_t b58prefix_bip32_privkey; //!< first bytes of an extended private key (xprv, tprv)
    uint32_t b58prefix_bip32_pubkey;  //!< first bytes of an extended public key (xpub, tpub)
    const unsigned char netmagic[4];  //!< first bytes of every message of the P2P protocol
    uint256 genesisblockhash;         //!< the hash of the first block, in the byte order of the network
    int default_port;                 //!< of the P2P protocol
    btc_dns_seed dnsseeds[8];         //!< the unused ones are empty

    uint32_t pow_limit_bits;       //!< the easiest target of the proof of work, in the format of a block header
    bool pow_allow_min_difficulty; //!< 20 minutes after the last block, one with the easiest target is valid
    bool pow_no_retargeting;       //!< the difficulty never changes

    uint256 genesis_merkle_root; //!< of the first block. Its target is pow_limit_bits, the version is 1
    uint32_t genesis_timestamp;  //!< of the first block
    uint32_t genesis_nonce;      //!< of the first block
} btc_chainparams;

//! The main network, with real bitcoins.
LIBBTC_API extern const btc_chainparams btc_chainparams_main;
//! The public test network (testnet3). Its coins have no value.
LIBBTC_API extern const btc_chainparams btc_chainparams_test;
//! A private test network on your own computer, where blocks can be made at will.
//!
//! Apart from SegWit, its addresses and keys look like those of testnet3.
LIBBTC_API extern const btc_chainparams btc_chainparams_regtest;

LIBBTC_END_DECL

#endif // __LIBBTC_CHAINPARAMS_H__
