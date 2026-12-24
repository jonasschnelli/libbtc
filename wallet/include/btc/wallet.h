/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* A wallet for receiving bitcoins, stored in one file. It can't spend them yet.

   It has one master key and gives out P2WPKH addresses (bc1q...) with the keys m/84h/0h/0h/0/i of BIP84, or
   m/84h/1h/0h/0/i on test networks. The application adds complete blocks, one after the other. The wallet stores
   the transactions that pay to its keys or spend from them, and forgets the rest:

   btc_wallet* wallet;
   char address[BTC_ADDRESS_MAX_SIZE];
   btc_error error = btc_wallet_create("wallet.db", BTC_WALLET_FORMAT_LOGDB, &btc_chainparams_main, password, &wallet);
   if (!error)
       error = btc_wallet_get_new_address(wallet, address, sizeof(address));
   ... btc_wallet_add_block(wallet, height, &header, txs) ...
   btc_wallet_close(wallet);

   A password encrypts the master key, and only the key: the addresses, the transactions and the balance stay readable.
   Everything works without the password, except for btc_wallet_get_master_key. WITHOUT A PASSWORD, THE MASTER KEY IS
   STORED IN PLAIN TEXT. Then everybody who can read the file can spend the bitcoins. Only the user who has created the
   file has access to it (mode 0600, not on Windows). A LOST PASSWORD CAN'T BE RESTORED.

   The file is locked as long as the wallet is open: nobody else can write or read it with libbtc, but it can be copied.
   After a crash or a power failure, it contains everything up to the last change that was written. An address that was
   given out is never lost. A wallet object must not be used by several threads at once. */

#ifndef __LIBBTC_WALLET_H__
#define __LIBBTC_WALLET_H__

#include <btc/address.h>
#include <btc/base58.h>
#include <btc/bip32.h>
#include <btc/block.h>
#include <btc/btc.h>
#include <btc/chainparams.h>
#include <btc/error.h>
#include <btc/tx.h>
#include <btc/vector.h>

LIBBTC_BEGIN_DECL

/* The wallet also watches this number of keys after the last address it has given out. An address can be missing
   in the file if it is an old backup */
#define BTC_WALLET_LOOKUP_WINDOW 100

/* The number of blocks that can be undone. Older ones are forgotten, but not their transactions */
#define BTC_WALLET_MAX_REORG 1000

typedef struct btc_wallet_ btc_wallet;

/* =================================== */
/* FILE */
/* =================================== */

/* Both formats can do the same. A wallet can't be converted from one to the other. More: doc/wallet.md */
typedef enum btc_wallet_format_ {
    BTC_WALLET_FORMAT_LOGDB = 0, /* the default: a small file that only grows at its end, see doc/logdb.md */
    BTC_WALLET_FORMAT_SQLITE     /* a SQLite database, for example to search it with SQL. Only if libbtc was built with
                                    WITH_SQLITE, otherwise there is BTC_ERR_UNSUPPORTED_FORMAT */
} btc_wallet_format;

/* If one of these functions fails, wallet_out is NULL. Every wallet has to be closed. */

//! Create a wallet with a new random master key. The file must not exist: BTC_ERR_FILE_EXISTS. password: NULL or an empty
//! text for a wallet that isn't encrypted. Only printable ASCII characters are allowed: BTC_ERR_INVALID_PASSWORD.
//! It can't be changed later. A password needs 128 MB of memory for a moment. The encrypted key is decrypted again as a
//! test, BTC_ERR_INVALID_DATA if that fails. No file is left after an error
LIBBTC_API btc_error btc_wallet_create(const char* path, btc_wallet_format format, const btc_chainparams* chain, const char* password, btc_wallet** wallet_out);

//! The same with an existing master key, which needs its private key: BTC_ERR_NO_KEY. birthday is the time when it was
//! created, as seconds since 1970. No earlier block is searched for its transactions. 0 if it isn't known
LIBBTC_API btc_error btc_wallet_create_from_key(const char* path, btc_wallet_format format, const btc_chainparams* chain, const btc_hdnode* master, uint64_t birthday, const char* password, btc_wallet** wallet_out);

//! open an existing wallet, without its password. The file knows its format
//! - BTC_ERR_FILE: the file doesn't exist or can't be used
//! - BTC_ERR_FILE_IN_USE: it is open somewhere else, also after waiting for half a second
//! - BTC_ERR_INVALID_DATA: it isn't a wallet, or it is damaged. Then it isn't changed
//! - BTC_ERR_WRONG_NETWORK, BTC_ERR_NEWER_VERSION, BTC_ERR_UNSUPPORTED_FORMAT
LIBBTC_API btc_error btc_wallet_open(const char* path, const btc_chainparams* chain, btc_wallet** wallet_out);

//! write everything and free the wallet, also after an error. NULL is allowed
LIBBTC_API btc_error btc_wallet_close(btc_wallet* wallet);

//! Write the last blocks to the disk. The wallet does it itself when it closes, for each new address, for each block
//! with a transaction for it, and after a few seconds
LIBBTC_API btc_error btc_wallet_flush(btc_wallet* wallet);

//! does btc_wallet_get_master_key need a password?
LIBBTC_API bool btc_wallet_is_encrypted(const btc_wallet* wallet);

//! The master key with its private key, for example to test the password. Erase it with btc_mem_zero after use.
//! NULL or an empty text for a wallet that isn't encrypted. Otherwise, this needs 128 MB of memory and some time on purpose
//! - BTC_ERR_WRONG_PASSWORD: also if it is NULL, or if the encrypted key is damaged
//! - BTC_ERR_NOT_ENCRYPTED: there is a password, but the wallet has none. If it had one before, DON'T USE ITS ADDRESSES,
//!   somebody has replaced the key
//! - BTC_ERR_INVALID_DATA: the addresses of the wallet don't belong to this key. DON'T USE THEM, somebody has changed
//!   the file. Also if the file is damaged, or if a memory mapper returns NULL
//!
//! After an error, master_out only contains zeros. After a success, all addresses of this open wallet belong to the master
//! key, the old ones and the next ones: they aren't in the file, the wallet calculates them from the public key
LIBBTC_API btc_error btc_wallet_get_master_key(btc_wallet* wallet, const char* password, btc_hdnode* master_out);

/* =================================== */
/* ADDRESSES */
/* =================================== */

//! The next address that was never used. It is on the disk before this function returns, so the same address is never
//! returned twice. address_size: BTC_ADDRESS_MAX_SIZE is always enough
LIBBTC_API btc_error btc_wallet_get_new_address(btc_wallet* wallet, char* address_out, size_t address_size);

/* enough for every path of an address, with the 0 at the end */
#define BTC_WALLET_PATH_MAX_SIZE 32

typedef struct btc_wallet_address_ {
    uint32_t index; /* the last number of the path */
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_address_type type;               /* always BTC_ADDRESS_P2WPKH for now */
    char path[BTC_WALLET_PATH_MAX_SIZE]; /* from the master key, like m/84h/0h/0h/0/5 */
    bool given_out;                      /* false: btc_wallet_get_new_address hasn't returned it yet */
    int64_t received;                    /* in total, including what was spent */
} btc_wallet_address;

//! all addresses that were given out, starting with the first one. Free the list with btc_free. It is NULL if it is empty
LIBBTC_API btc_error btc_wallet_get_addresses(btc_wallet* wallet, btc_wallet_address** addresses_out, size_t* count_out);

//! Does this address belong to the wallet? It also finds the next BTC_WALLET_LOOKUP_WINDOW ones, see given_out: another
//! copy of the file could have returned them. To be sure that nobody has changed the file, also call
//! btc_wallet_get_master_key with the password.
//! - BTC_ERR_NOT_FOUND: it isn't one of these addresses
//! - BTC_ERR_INVALID_ADDRESS, BTC_ERR_WRONG_NETWORK
//!
//! After an error, address_out only contains zeros
LIBBTC_API btc_error btc_wallet_find_address(btc_wallet* wallet, const char* address, btc_wallet_address* address_out);

/* =================================== */
/* BLOCKS */
/* =================================== */

typedef struct btc_wallet_block_ {
    uint32_t height;
    uint256 hash;
    uint32_t timestamp;
} btc_wallet_block;

//! the last block that was added
//! BTC_ERR_NOT_FOUND: there is none. Start with the first block with a time >= btc_wallet_get_scan_start_time
LIBBTC_API btc_error btc_wallet_get_last_block(btc_wallet* wallet, btc_wallet_block* block_out);

//! 2 hours before the master key was created, because the time in a block can be wrong
LIBBTC_API uint32_t btc_wallet_get_scan_start_time(const btc_wallet* wallet);

//! Add the next block of the chain with all its transactions (btc_tx). The wallet doesn't check the proof of work and
//! the merkle root, so only add blocks from a source that does, like the block scanner of btc_net.
//! After an error, nothing of this block is stored. If it wasn't one of the first two, the blocks since the last flush can
//! be missing too, so ask for the last block again:
//! - BTC_ERR_INVALID_ARGUMENT: the block doesn't follow the last one. See btc_wallet_follow_chain
//! - BTC_ERR_INVALID_AMOUNT: an output for the wallet has an impossible amount
//! - BTC_ERR_FILE, BTC_ERR_INVALID_DATA
LIBBTC_API btc_error btc_wallet_add_block(btc_wallet* wallet, uint32_t height, const btc_block_header* header, const vector* txs);

//! returns the hash of a block of the best chain, or false if the height isn't known
typedef bool (*btc_wallet_get_hash_cb)(void* ctx, uint32_t height, uint256 hash_out);

//! Undo all blocks that aren't part of the best chain any more, after a reorganization. Their transactions are removed,
//! and what they have spent is unspent again. Then continue with the block after btc_wallet_get_last_block.
//! If all known blocks are different, the wallet starts from the beginning. If the chain only ends earlier, nothing changes
//! undone_out: number of blocks, can be NULL
LIBBTC_API btc_error btc_wallet_follow_chain(btc_wallet* wallet, uint32_t tip_height, btc_wallet_get_hash_cb get_hash, void* ctx, uint32_t* undone_out);

//! forget all blocks and transactions, to search them again. The addresses stay
LIBBTC_API btc_error btc_wallet_forget_blocks(btc_wallet* wallet);

/* =================================== */
/* MONEY */
/* =================================== */

typedef struct btc_wallet_balance_ {
    int64_t available; /* in satoshis, without the next one */
    int64_t immature;  /* new coins from mining. They can be spent after 100 more blocks */
} btc_wallet_balance;

LIBBTC_API btc_error btc_wallet_get_balance(btc_wallet* wallet, btc_wallet_balance* balance_out);

typedef struct btc_wallet_output_ {
    uint256 txid;
    uint32_t n;
    int64_t value;
    char address[BTC_ADDRESS_MAX_SIZE];
    uint32_t key_index;
    uint32_t height; /* of the block with the transaction */
    bool immature;
    bool spent;
    uint256 spent_by; /* the transaction that has spent it, or zeros */
} btc_wallet_output;

//! The outputs that belong to the wallet, in the order of the chain. Free the list with btc_free. It is NULL if it is empty
LIBBTC_API btc_error btc_wallet_get_outputs(btc_wallet* wallet, bool with_spent, btc_wallet_output** outputs_out, size_t* count_out);

typedef struct btc_wallet_tx_ {
    uint256 txid;
    uint32_t height;
    uint32_t timestamp; /* of the block */
    bool coinbase;
    int64_t received; /* the outputs for the wallet */
    int64_t spent;    /* the outputs of the wallet that it spends. The balance has changed by received - spent */
} btc_wallet_tx;

//! The transactions that belong to the wallet, in the order of the chain. Free the list with btc_free. It is NULL if it is empty
LIBBTC_API btc_error btc_wallet_get_transactions(btc_wallet* wallet, btc_wallet_tx** txs_out, size_t* count_out);

//! a complete transaction, free it with btc_tx_free. BTC_ERR_NOT_FOUND if it doesn't belong to the wallet
LIBBTC_API btc_error btc_wallet_get_transaction(btc_wallet* wallet, const uint256 txid, btc_tx** tx_out);

LIBBTC_END_DECL

#endif // __LIBBTC_WALLET_H__
