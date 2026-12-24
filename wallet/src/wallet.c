/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* open, close and unlink are part of POSIX, Linux hides them in strict C99. Has to be the first line of code */
#define _DEFAULT_SOURCE 1

#include <btc/wallet.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include <sqlite3.h>

#include <btc/chacha20poly1305.h>
#include <btc/cstr.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/script.h>
#include <btc/scrypt.h>
#include <btc/serialize.h>

#include "crypto_common.h"

/* "lbtc", so that programs like "file" can recognize it */
#define APPLICATION_ID 0x6c627463
/* Older versions of libbtc can't open a file with a higher number */
#define SCHEMA_VERSION 2

/* the text of an extended private key has 111 characters */
#define MAX_SECRET_LENGTH 128
#define SALT_LENGTH 16

/* like the wallet of Bitcoin Core */
static const uint64_t SCAN_START_GAP_S = 2 * 60 * 60;
/* Bitcoin Core also waits one block longer than necessary before it spends new coins */
static const uint32_t COINBASE_MATURITY = 100;
/* writing to the disk is slow, so it isn't done for each block without a transaction for us */
static const uint64_t MAX_TRANSACTION_TIME_S = 5;
/* indexes above are for hardened keys */
static const uint32_t MAX_KEYS = 0x80000000;
static const int64_t MAX_MONEY = 21000000 * (int64_t)100000000;

/* 128 MB of memory, and about 0.1 to 0.5 seconds. They are stored in the file, so new files can use more later */
static const uint32_t SCRYPT_N = 1 << 17;
static const uint32_t SCRYPT_R = 8;
static const uint32_t SCRYPT_P = 1;
/* A damaged file must not use all memory of the computer: n * r for 1 GB. scrypt also needs memory for r * p, which is
   only small if r is limited too */
static const uint64_t MAX_SCRYPT_N_R = 1 << 23;
static const uint32_t MAX_SCRYPT_R = 64;
static const uint32_t MAX_SCRYPT_P = 16;

/* A transaction is only here if it has an output for us, or spends one. When a block is undone, its transactions are
   deleted, and SQLite does the rest: their outputs disappear, and what they have spent is unspent again */
static const char* const SCHEMA =
    "CREATE TABLE meta (key TEXT PRIMARY KEY NOT NULL, value NOT NULL) WITHOUT ROWID;"
    /* The master key. The type says what the value is, so that there can be other ones later. Now it is always 'xprv',
       the extended private key of the root as text. Without a salt, it isn't encrypted */
    "CREATE TABLE secrets (id INTEGER PRIMARY KEY CHECK (id = 0), type TEXT NOT NULL, value NOT NULL,"
    "  salt BLOB, scrypt_n INTEGER, scrypt_r INTEGER, scrypt_p INTEGER);"
    "CREATE TRIGGER secrets_update BEFORE UPDATE ON secrets BEGIN SELECT RAISE(ABORT, 'a key never changes'); END;"
    "CREATE TRIGGER secrets_delete BEFORE DELETE ON secrets BEGIN SELECT RAISE(ABORT, 'a key is never deleted'); END;"
    /* the last blocks, to recognize a reorganization */
    "CREATE TABLE blocks (height INTEGER PRIMARY KEY, hash BLOB NOT NULL CHECK (length(hash) = 32), time INTEGER NOT NULL);"
    "CREATE TABLE txs (txid BLOB PRIMARY KEY NOT NULL CHECK (length(txid) = 32), height INTEGER NOT NULL,"
    "  position INTEGER NOT NULL, time INTEGER NOT NULL, raw BLOB NOT NULL) WITHOUT ROWID;"
    "CREATE INDEX txs_height ON txs (height, position);"
    "CREATE TABLE outputs (txid BLOB NOT NULL REFERENCES txs (txid) ON DELETE CASCADE, n INTEGER NOT NULL,"
    "  value INTEGER NOT NULL CHECK (value BETWEEN 0 AND 2100000000000000), key_index INTEGER NOT NULL,"
    "  spent_by BLOB REFERENCES txs (txid) ON DELETE SET NULL, PRIMARY KEY (txid, n)) WITHOUT ROWID;"
    "CREATE INDEX outputs_spent_by ON outputs (spent_by);";

struct btc_wallet_ {
    sqlite3* db;
    sqlite3_stmt* find_output; /* used for every input of a block */
    const btc_chainparams* chain;
    btc_hdnode receive_node; /* m/84h/0h/0h/0, only the public key */
    bool is_encrypted;
    uint64_t birthday;

    uint32_t next_index; /* of the next new address */
    bool has_outputs;    /* there is something that could be spent */
    bool has_last_block;
    btc_wallet_block last_block;

    /* HASH160 of all public keys that we watch, the position is the index of the key */
    uint160* key_hashes;
    uint32_t key_count;
    uint32_t key_alloc;
    /* A hash table with open addressing to find them: 0, or the index + 1. The size is a power of 2 */
    uint32_t* key_table;
    uint32_t key_table_size;

    bool in_transaction; /* something isn't on the disk yet */
    uint64_t transaction_time;
};

/* =================================== */
/* SQLITE */
/* =================================== */

static btc_error error_from_sqlite(int code)
{
    switch (code & 0xff) { /* without the details */
    case SQLITE_OK:
    case SQLITE_ROW:
    case SQLITE_DONE:
        return BTC_OK;
    case SQLITE_BUSY:
    case SQLITE_LOCKED:
        return BTC_ERR_FILE_IN_USE;
    case SQLITE_CORRUPT:
    case SQLITE_NOTADB:
    case SQLITE_CONSTRAINT:
    case SQLITE_MISMATCH:
    case SQLITE_ERROR: /* a table is missing, or the sum of the amounts is too large */
        return BTC_ERR_INVALID_DATA;
    default:
        return BTC_ERR_FILE;
    }
}

static btc_error run_sql(sqlite3* db, const char* sql)
{
    return error_from_sqlite(sqlite3_exec(db, sql, NULL, NULL, NULL));
}

/* returns NULL after an error, which finish_statement reports. All sqlite3 functions accept NULL */
static sqlite3_stmt* prepare(btc_wallet* wallet, const char* sql)
{
    sqlite3_stmt* statement = NULL;
    sqlite3_prepare_v2(wallet->db, sql, -1, &statement, NULL);
    return statement;
}

/* the data has to stay valid until the statement is finished */
static void bind_hash(sqlite3_stmt* statement, int position, const uint256 hash)
{
    sqlite3_bind_blob(statement, position, hash, BTC_HASH_LENGTH, SQLITE_STATIC);
}

/* true if there is a (next) row */
static bool next_row(sqlite3_stmt* statement)
{
    return statement && sqlite3_step(statement) == SQLITE_ROW;
}

/* free a statement, and return the error of the last step */
static btc_error finish_statement(btc_wallet* wallet, sqlite3_stmt* statement)
{
    if (!statement)
        return error_from_sqlite(sqlite3_errcode(wallet->db));
    return error_from_sqlite(sqlite3_finalize(statement));
}

/* run a statement that has no result */
static btc_error execute(btc_wallet* wallet, sqlite3_stmt* statement)
{
    next_row(statement);
    return finish_statement(wallet, statement);
}

static bool read_hash(sqlite3_stmt* statement, int column, uint256 hash_out)
{
    const void* data = sqlite3_column_blob(statement, column);
    if (!data || sqlite3_column_bytes(statement, column) != BTC_HASH_LENGTH)
        return false;
    memcpy(hash_out, data, BTC_HASH_LENGTH);
    return true;
}

/* returns false if the number doesn't fit */
static bool read_u32(sqlite3_stmt* statement, int column, uint32_t* value_out)
{
    const sqlite3_int64 value = sqlite3_column_int64(statement, column);
    *value_out = (uint32_t)value;
    return value >= 0 && value <= UINT32_MAX && sqlite3_column_type(statement, column) == SQLITE_INTEGER;
}

static btc_error set_meta(btc_wallet* wallet, const char* key, sqlite3_int64 value)
{
    sqlite3_stmt* statement = prepare(wallet, "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)");
    sqlite3_bind_text(statement, 1, key, -1, SQLITE_STATIC);
    sqlite3_bind_int64(statement, 2, value);
    return execute(wallet, statement);
}

static btc_error get_meta(btc_wallet* wallet, const char* key, sqlite3_int64* value_out)
{
    sqlite3_stmt* statement = prepare(wallet, "SELECT value FROM meta WHERE key = ? AND typeof(value) = 'integer'");
    sqlite3_bind_text(statement, 1, key, -1, SQLITE_STATIC);
    const bool found = next_row(statement);
    *value_out = found ? sqlite3_column_int64(statement, 0) : 0;
    const btc_error error = finish_statement(wallet, statement);
    return error || found ? error : BTC_ERR_INVALID_DATA;
}

/* the value of a pragma, or -1 */
static sqlite3_int64 get_pragma(btc_wallet* wallet, const char* sql, btc_error* error_out)
{
    sqlite3_stmt* statement = prepare(wallet, sql);
    const sqlite3_int64 value = next_row(statement) ? sqlite3_column_int64(statement, 0) : -1;
    *error_out = finish_statement(wallet, statement);
    return value;
}

/* =================================== */
/* KEYS */
/* =================================== */

static void insert_key(btc_wallet* wallet, uint32_t index)
{
    /* the bytes of the hash are random, and the table is never full */
    uint32_t slot = read_le32(wallet->key_hashes[index]) & (wallet->key_table_size - 1);
    while (wallet->key_table[slot] != 0)
        slot = (slot + 1) & (wallet->key_table_size - 1);
    wallet->key_table[slot] = index + 1;
}

static bool find_key(const btc_wallet* wallet, const uint8_t* hash, uint32_t* index_out)
{
    uint32_t slot = read_le32(hash) & (wallet->key_table_size - 1);
    for (; wallet->key_table[slot] != 0; slot = (slot + 1) & (wallet->key_table_size - 1)) {
        const uint32_t index = wallet->key_table[slot] - 1;
        if (memcmp(wallet->key_hashes[index], hash, sizeof(uint160)) == 0) {
            *index_out = index;
            return true;
        }
    }
    return false;
}

/* derive all keys up to the end of the lookup window */
static btc_error derive_keys(btc_wallet* wallet)
{
    if (wallet->next_index > MAX_KEYS - BTC_WALLET_LOOKUP_WINDOW)
        return BTC_ERR_INVALID_DATA;
    const uint32_t count = wallet->next_index + BTC_WALLET_LOOKUP_WINDOW;
    if (count > wallet->key_alloc) {
        uint32_t alloc = 256;
        while (alloc < count)
            alloc *= 2;
        wallet->key_hashes = btc_realloc(wallet->key_hashes, (size_t)alloc * sizeof(uint160));
        wallet->key_alloc = alloc;
        /* at least half of the table is empty */
        btc_free(wallet->key_table);
        wallet->key_table_size = 2 * alloc;
        wallet->key_table = btc_calloc(wallet->key_table_size, sizeof(uint32_t));
        for (uint32_t i = 0; i < wallet->key_count; i++)
            insert_key(wallet, i);
    }
    for (; wallet->key_count < count; wallet->key_count++) {
        btc_hdnode node = wallet->receive_node;
        if (!btc_hdnode_public_ckd(&node, wallet->key_count))
            return BTC_ERR_INVALID_KEY; /* the probability is 2^-127 */
        btc_hdnode_get_hash160(&node, wallet->key_hashes[wallet->key_count]);
        insert_key(wallet, wallet->key_count);
    }
    return BTC_OK;
}

/* the key that the script of an output pays to */
static bool find_key_of_script(const btc_wallet* wallet, const cstring* script, uint32_t* index_out)
{
    /* P2WPKH: version 0 and 20 bytes */
    return script && script->len == 2 + sizeof(uint160) && script->str[0] == OP_0 && script->str[1] == sizeof(uint160) &&
           find_key(wallet, (const uint8_t*)script->str + 2, index_out);
}

static bool find_key_of_output(const btc_wallet* wallet, const btc_tx_out* out, uint32_t* index_out)
{
    return find_key_of_script(wallet, out->script_pubkey, index_out);
}

static btc_error get_address(const btc_wallet* wallet, uint32_t index, char* address_out, size_t address_size)
{
    static const uint8_t start[2] = {OP_0, sizeof(uint160)};
    cstring* script = cstr_new_sz(sizeof(start) + sizeof(uint160));
    ser_bytes(script, start, sizeof(start));
    ser_bytes(script, wallet->key_hashes[index], sizeof(uint160));
    const btc_error error = btc_address_from_script(script, wallet->chain, address_out, address_size);
    cstr_free(script, true);
    return error;
}

/* =================================== */
/* STATE */
/* =================================== */

/* read everything from the file that can change */
static btc_error load_state(btc_wallet* wallet)
{
    sqlite3_int64 next_index;
    btc_error error = get_meta(wallet, "next_index", &next_index);
    if (error)
        return error;
    if (next_index < 0 || next_index > MAX_KEYS - BTC_WALLET_LOOKUP_WINDOW)
        return BTC_ERR_INVALID_DATA;
    wallet->next_index = (uint32_t)next_index;

    sqlite3_stmt* statement = prepare(wallet, "SELECT EXISTS (SELECT 1 FROM outputs)");
    wallet->has_outputs = next_row(statement) && sqlite3_column_int(statement, 0) != 0;
    error = finish_statement(wallet, statement);
    if (error)
        return error;

    btc_wallet_block* last = &wallet->last_block;
    memset(last, 0, sizeof(*last));
    statement = prepare(wallet, "SELECT height, hash, time FROM blocks ORDER BY height DESC LIMIT 1");
    wallet->has_last_block = next_row(statement);
    const bool valid = !wallet->has_last_block || (read_u32(statement, 0, &last->height) && read_hash(statement, 1, last->hash) && read_u32(statement, 2, &last->timestamp));
    error = finish_statement(wallet, statement);
    if (error)
        return error;
    return valid ? derive_keys(wallet) : BTC_ERR_INVALID_DATA;
}

static btc_error begin(btc_wallet* wallet)
{
    if (wallet->in_transaction)
        return BTC_OK;
    const btc_error error = run_sql(wallet->db, "BEGIN IMMEDIATE");
    wallet->in_transaction = !error;
    wallet->transaction_time = (uint64_t)time(NULL);
    return error;
}

/* go back to what is on the disk. Returns the error that is the reason */
static btc_error cancel(btc_wallet* wallet, btc_error error)
{
    sqlite3_reset(wallet->find_output);
    /* after some errors, SQLite has already done it */
    if (!sqlite3_get_autocommit(wallet->db))
        run_sql(wallet->db, "ROLLBACK");
    wallet->in_transaction = false;
    load_state(wallet);
    return error;
}

static btc_error commit(btc_wallet* wallet)
{
    if (!wallet->in_transaction)
        return BTC_OK;
    const btc_error error = run_sql(wallet->db, "COMMIT");
    if (error)
        return cancel(wallet, error);
    wallet->in_transaction = false;
    return BTC_OK;
}

btc_error btc_wallet_flush(btc_wallet* wallet)
{
    return wallet ? commit(wallet) : BTC_ERR_INVALID_ARGUMENT;
}

/* =================================== */
/* FILE */
/* =================================== */

static bool is_mainnet(const btc_chainparams* chain)
{
    return memcmp(chain->genesisblockhash, btc_chainparams_main.genesisblockhash, BTC_HASH_LENGTH) == 0;
}

static const char* get_account_path(const btc_chainparams* chain)
{
    return is_mainnet(chain) ? "m/84h/0h/0h" : "m/84h/1h/0h";
}

/* The account m/84h/0h/0h, or m/84h/1h/0h on test networks. Its public key is enough for all addresses, but not for
   spending. It is in the file, so the wallet only needs the password for the private keys */
static btc_error derive_account(const btc_wallet* wallet, const btc_hdnode* master, btc_hdnode* account_out)
{
    return btc_hdnode_derive(master, get_account_path(wallet->chain), account_out);
}

static btc_error store_account(btc_wallet* wallet, const btc_hdnode* master)
{
    char text[MAX_SECRET_LENGTH];
    btc_hdnode account;
    btc_error error = derive_account(wallet, master, &account);
    if (!error && !btc_hdnode_serialize_public(&account, wallet->chain, text, sizeof(text)))
        error = BTC_ERR_INVALID_KEY;
    btc_mem_zero(&account, sizeof(account));
    if (error)
        return error;
    sqlite3_stmt* statement = prepare(wallet, "INSERT INTO meta (key, value) VALUES ('account', ?)");
    sqlite3_bind_text(statement, 1, text, -1, SQLITE_STATIC);
    return execute(wallet, statement);
}

static btc_error load_account(btc_wallet* wallet)
{
    btc_hdnode* node = &wallet->receive_node;
    sqlite3_stmt* statement = prepare(wallet, "SELECT value FROM meta WHERE key = 'account'");
    const char* text = next_row(statement) ? (const char*)sqlite3_column_text(statement, 0) : NULL;
    const bool valid = text && btc_hdnode_deserialize(text, wallet->chain, node) && !btc_hdnode_has_privkey(node) && btc_hdnode_public_ckd(node, 0);
    const btc_error error = finish_statement(wallet, statement);
    return error || valid ? error : BTC_ERR_INVALID_DATA;
}

/* =================================== */
/* MASTER KEY */
/* =================================== */

/* one row of the table secrets */
typedef struct stored_secret_ {
    uint8_t value[MAX_SECRET_LENGTH + BTC_CHACHA20POLY1305_TAG_LENGTH + 1]; /* always ends with a 0 */
    size_t length;
    bool is_encrypted;
    uint8_t salt[SALT_LENGTH];
    uint32_t n;
    uint32_t r;
    uint32_t p;
} stored_secret;

static const char SECRET_TYPE[] = "xprv";

/* Encrypt or decrypt the value. The type isn't encrypted, but a changed one is noticed */
static btc_error crypt_secret(stored_secret* secret, const char* password, bool encrypt)
{
    /* The same key and nonce must never encrypt two messages. Every key is only used once, because of its new salt */
    static const uint8_t nonce[BTC_CHACHA20POLY1305_NONCE_LENGTH] = {0};
    const uint8_t* type = (const uint8_t*)SECRET_TYPE;
    uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH];
    if (!btc_scrypt((const uint8_t*)password, strlen(password), secret->salt, sizeof(secret->salt), secret->n, secret->r, secret->p, key, sizeof(key)))
        return BTC_ERR_INVALID_DATA;
    bool ok;
    if (encrypt) {
        ok = btc_chacha20poly1305_encrypt(key, nonce, type, strlen(SECRET_TYPE), secret->value, secret->length, secret->value);
        secret->length += BTC_CHACHA20POLY1305_TAG_LENGTH;
    } else {
        ok = btc_chacha20poly1305_decrypt(key, nonce, type, strlen(SECRET_TYPE), secret->value, secret->length, secret->value);
        secret->length = ok ? secret->length - BTC_CHACHA20POLY1305_TAG_LENGTH : 0;
        secret->value[secret->length] = 0; /* the tag is behind the text */
    }
    btc_mem_zero(key, sizeof(key));
    return ok ? BTC_OK : BTC_ERR_WRONG_PASSWORD;
}

/* password can be NULL */
static btc_error store_secret(btc_wallet* wallet, const btc_hdnode* master, const char* password)
{
    stored_secret secret = {{0}, 0, password != NULL, {0}, SCRYPT_N, SCRYPT_R, SCRYPT_P};
    if (!btc_hdnode_serialize_private(master, wallet->chain, (char*)secret.value, MAX_SECRET_LENGTH))
        return BTC_ERR_INVALID_KEY;
    secret.length = strlen((const char*)secret.value);
    btc_error error = BTC_OK;
    if (password)
        error = btc_random_bytes(secret.salt, sizeof(secret.salt), 0) ? crypt_secret(&secret, password, true) : BTC_ERR_RANDOM;
    if (!error) {
        /* what isn't bound is NULL */
        sqlite3_stmt* statement = prepare(wallet, "INSERT INTO secrets (id, type, value, salt, scrypt_n, scrypt_r, scrypt_p) VALUES (0, ?, ?, ?, ?, ?, ?)");
        sqlite3_bind_text(statement, 1, SECRET_TYPE, -1, SQLITE_STATIC);
        if (password) {
            sqlite3_bind_blob(statement, 2, secret.value, (int)secret.length, SQLITE_STATIC);
            sqlite3_bind_blob(statement, 3, secret.salt, sizeof(secret.salt), SQLITE_STATIC);
            sqlite3_bind_int64(statement, 4, secret.n);
            sqlite3_bind_int64(statement, 5, secret.r);
            sqlite3_bind_int64(statement, 6, secret.p);
        } else {
            sqlite3_bind_text(statement, 2, (const char*)secret.value, (int)secret.length, SQLITE_STATIC);
        }
        error = execute(wallet, statement);
    }
    btc_mem_zero(&secret, sizeof(secret));
    return error;
}

static btc_error load_secret(btc_wallet* wallet, stored_secret* secret_out)
{
    memset(secret_out, 0, sizeof(*secret_out));
    btc_error result = BTC_ERR_INVALID_DATA;
    sqlite3_stmt* statement = prepare(wallet, "SELECT type, value, salt, scrypt_n, scrypt_r, scrypt_p FROM secrets WHERE id = 0");
    if (next_row(statement)) {
        const char* type = (const char*)sqlite3_column_text(statement, 0);
        const void* value = sqlite3_column_blob(statement, 1);
        const int length = sqlite3_column_bytes(statement, 1);
        if (type && strcmp(type, SECRET_TYPE) != 0) {
            result = BTC_ERR_NEWER_VERSION;
        } else if (type && value && length < (int)sizeof(secret_out->value)) {
            memcpy(secret_out->value, value, (size_t)length);
            secret_out->length = (size_t)length;
            secret_out->is_encrypted = sqlite3_column_type(statement, 2) != SQLITE_NULL;
            result = BTC_OK;
        }
    }
    if (!result && secret_out->is_encrypted) {
        const void* salt = sqlite3_column_blob(statement, 2);
        const bool valid = salt && sqlite3_column_bytes(statement, 2) == SALT_LENGTH && read_u32(statement, 3, &secret_out->n) &&
                           read_u32(statement, 4, &secret_out->r) && read_u32(statement, 5, &secret_out->p) &&
                           (uint64_t)secret_out->n * secret_out->r <= MAX_SCRYPT_N_R && secret_out->r <= MAX_SCRYPT_R &&
                           secret_out->p <= MAX_SCRYPT_P;
        if (valid)
            memcpy(secret_out->salt, salt, SALT_LENGTH);
        else
            result = BTC_ERR_INVALID_DATA;
    }
    const btc_error error = finish_statement(wallet, statement);
    return error ? error : result;
}

bool btc_wallet_is_encrypted(const btc_wallet* wallet)
{
    return wallet->is_encrypted;
}

btc_error btc_wallet_get_master_key(btc_wallet* wallet, const char* password, btc_hdnode* master_out)
{
    if (!master_out)
        return BTC_ERR_INVALID_ARGUMENT;
    memset(master_out, 0, sizeof(*master_out));
    if (!wallet)
        return BTC_ERR_INVALID_ARGUMENT;

    stored_secret secret;
    btc_hdnode master, account;
    btc_error error = load_secret(wallet, &secret);
    if (!error && secret.is_encrypted)
        error = password ? crypt_secret(&secret, password, false) : BTC_ERR_WRONG_PASSWORD;
    else if (!error && password && password[0])
        error = BTC_ERR_NOT_ENCRYPTED; /* somebody could have replaced the encrypted key with another one */
    if (!error && (!btc_hdnode_deserialize((const char*)secret.value, wallet->chain, &master) || !btc_hdnode_has_privkey(&master)))
        error = BTC_ERR_INVALID_DATA;
    btc_mem_zero(&secret, sizeof(secret));
    if (!error)
        error = derive_account(wallet, &master, &account);
    if (!error) {
        /* Do the addresses belong to this key? If somebody has changed the account in the file, they are paid. The chain
           code doesn't have to be compared, the public key of a child depends on it */
        if (btc_hdnode_public_ckd(&account, 0) && memcmp(account.public_key, wallet->receive_node.public_key, sizeof(account.public_key)) == 0)
            *master_out = master;
        else
            error = BTC_ERR_INVALID_DATA;
    }
    btc_mem_zero(&master, sizeof(master));
    btc_mem_zero(&account, sizeof(account));
    return error;
}

/* load the public key, and check as much as possible without the password */
static btc_error load_keys(btc_wallet* wallet)
{
    stored_secret secret;
    btc_error error = load_account(wallet);
    if (!error)
        error = load_secret(wallet, &secret);
    wallet->is_encrypted = !error && secret.is_encrypted;
    btc_mem_zero(&secret, sizeof(secret));
    if (!error && !wallet->is_encrypted) {
        btc_hdnode master;
        error = btc_wallet_get_master_key(wallet, NULL, &master);
        btc_mem_zero(&master, sizeof(master));
    }
    return error;
}

/* =================================== */
/* OPEN AND CLOSE */
/* =================================== */

/* settings that aren't stored in the file */
static btc_error configure(btc_wallet* wallet)
{
    sqlite3_busy_timeout(wallet->db, 500); /* ms, a program could be closing the file right now */
    /* Lose nothing after a crash or a power failure, overwrite what is deleted, and lock the file until it is closed.
       A journal can contain everything that the file contains, and SQLite gives it the same permissions */
    return run_sql(wallet->db, "PRAGMA foreign_keys = ON;"
                               "PRAGMA secure_delete = ON;"
                               "PRAGMA synchronous = EXTRA;"
                               "PRAGMA fullfsync = ON;"
                               "PRAGMA temp_store = MEMORY;"
                               "PRAGMA trusted_schema = OFF;"
                               "PRAGMA locking_mode = EXCLUSIVE;"
                               "BEGIN EXCLUSIVE; COMMIT");
}

static btc_error check_file(btc_wallet* wallet)
{
    btc_error error;
    const sqlite3_int64 id = get_pragma(wallet, "PRAGMA application_id", &error);
    if (error)
        return error;
    if (id != APPLICATION_ID)
        return BTC_ERR_INVALID_DATA;
    const sqlite3_int64 version = get_pragma(wallet, "PRAGMA user_version", &error);
    if (error)
        return error;
    if (version != SCHEMA_VERSION)
        return version > SCHEMA_VERSION ? BTC_ERR_NEWER_VERSION : BTC_ERR_INVALID_DATA;

    /* the text "ok" is the only row if there is no error */
    sqlite3_stmt* statement = prepare(wallet, "PRAGMA integrity_check(1)");
    const bool intact = next_row(statement) && sqlite3_column_text(statement, 0) && strcmp((const char*)sqlite3_column_text(statement, 0), "ok") == 0;
    error = finish_statement(wallet, statement);
    if (error)
        return error;
    statement = prepare(wallet, "PRAGMA foreign_key_check");
    const bool inconsistent = next_row(statement);
    error = finish_statement(wallet, statement);
    if (error)
        return error;
    if (!intact || inconsistent)
        return BTC_ERR_INVALID_DATA;

    uint256 genesis;
    statement = prepare(wallet, "SELECT value FROM meta WHERE key = 'genesis'");
    const bool found = next_row(statement) && read_hash(statement, 0, genesis);
    error = finish_statement(wallet, statement);
    if (error || !found)
        return error ? error : BTC_ERR_INVALID_DATA;
    return memcmp(genesis, wallet->chain->genesisblockhash, BTC_HASH_LENGTH) == 0 ? BTC_OK : BTC_ERR_WRONG_NETWORK;
}

static btc_error fill_new_file(btc_wallet* wallet, const btc_hdnode* master, uint64_t birthday, const char* password)
{
    char pragmas[100];
    snprintf(pragmas, sizeof(pragmas), "PRAGMA application_id = %d; PRAGMA user_version = %d", APPLICATION_ID, SCHEMA_VERSION);
    btc_error error = begin(wallet);
    if (!error)
        error = run_sql(wallet->db, pragmas);
    if (!error)
        error = run_sql(wallet->db, SCHEMA);
    if (!error) {
        sqlite3_stmt* statement = prepare(wallet, "INSERT INTO meta (key, value) VALUES ('genesis', ?)");
        bind_hash(statement, 1, wallet->chain->genesisblockhash);
        error = execute(wallet, statement);
    }
    if (!error)
        error = set_meta(wallet, "birthday", (sqlite3_int64)birthday);
    if (!error)
        error = set_meta(wallet, "next_index", 0);
    if (!error)
        error = store_account(wallet, master); /* also checks if the key is valid */
    if (!error)
        error = store_secret(wallet, master, password);
    return error ? error : commit(wallet);
}

/* open the file. master is NULL if it isn't a new one */
static btc_error open_file(const char* path, const btc_chainparams* chain, const btc_hdnode* master, uint64_t birthday, const char* password, btc_wallet** wallet_out)
{
    btc_wallet* wallet = btc_calloc(1, sizeof(*wallet));
    wallet->chain = chain;
    /* the file always exists, so SQLite must not create it */
    btc_error error = error_from_sqlite(sqlite3_open_v2(path, &wallet->db, SQLITE_OPEN_READWRITE, NULL));
    if (!error)
        error = configure(wallet);
    if (!error && master)
        error = fill_new_file(wallet, master, birthday, password);
    if (!error)
        error = check_file(wallet);
    if (!error)
        error = load_keys(wallet);
    if (!error) {
        sqlite3_int64 value;
        error = get_meta(wallet, "birthday", &value);
        wallet->birthday = value > 0 ? (uint64_t)value : 0;
    }
    if (!error)
        error = load_state(wallet);
    if (!error) {
        wallet->find_output = prepare(wallet, "SELECT spent_by IS NOT NULL FROM outputs WHERE txid = ? AND n = ?");
        if (!wallet->find_output)
            error = BTC_ERR_INVALID_DATA;
    }
    if (error) {
        btc_wallet_close(wallet);
        return error;
    }
    *wallet_out = wallet;
    return BTC_OK;
}

/* an empty file that only its owner can read. SQLite would use the permissions of all other files */
static btc_error create_file(const char* path)
{
#ifdef _WIN32
    const int fd = _open(path, _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    const int fd = open(path, O_CREAT | O_EXCL | O_RDWR, S_IRUSR | S_IWUSR);
#endif
    if (fd < 0)
        return errno == EEXIST ? BTC_ERR_FILE_EXISTS : BTC_ERR_FILE;
#ifdef _WIN32
    _close(fd);
#else
    close(fd);
#endif
    return BTC_OK;
}

/* other characters can have different bytes on another computer */
static bool is_valid_password(const char* password)
{
    for (; *password; password++) {
        if (*password < ' ' || *password > '~')
            return false;
    }
    return true;
}

/* Is the encrypted key in the new file really the one of its addresses? An error of the memory during the encryption would
   make it useless, and nobody would notice it before the bitcoins are lost */
static btc_error test_password(btc_wallet* wallet, const char* password)
{
    btc_hdnode master;
    const btc_error error = btc_wallet_get_master_key(wallet, password, &master);
    btc_mem_zero(&master, sizeof(master));
    return error ? BTC_ERR_INVALID_DATA : BTC_OK; /* the password itself can't be wrong */
}

btc_error btc_wallet_create_from_key(const char* path, const btc_chainparams* chain, const btc_hdnode* master, uint64_t birthday, const char* password, btc_wallet** wallet_out)
{
    if (!wallet_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *wallet_out = NULL;
    if (!path || !path[0] || !chain || !master || birthday > INT64_MAX)
        return BTC_ERR_INVALID_ARGUMENT;
    if (!btc_hdnode_has_privkey(master))
        return BTC_ERR_NO_KEY;
    if (password && !password[0])
        password = NULL;
    if (password && !is_valid_password(password))
        return BTC_ERR_INVALID_PASSWORD;
    btc_error error = create_file(path);
    if (error)
        return error;
    error = open_file(path, chain, master, birthday, password, wallet_out);
    if (!error && password) {
        error = test_password(*wallet_out, password);
        if (error) {
            btc_wallet_close(*wallet_out);
            *wallet_out = NULL;
        }
    }
    if (error)
        remove(path); /* it has never contained anything useful */
    return error;
}

btc_error btc_wallet_create(const char* path, const btc_chainparams* chain, const char* password, btc_wallet** wallet_out)
{
    btc_hdnode master;
    if (!wallet_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *wallet_out = NULL;
    btc_error error = btc_hdnode_generate(&master);
    if (!error)
        error = btc_wallet_create_from_key(path, chain, &master, (uint64_t)time(NULL), password, wallet_out);
    btc_mem_zero(&master, sizeof(master));
    return error;
}

btc_error btc_wallet_open(const char* path, const btc_chainparams* chain, btc_wallet** wallet_out)
{
    if (!wallet_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *wallet_out = NULL;
    if (!path || !path[0] || !chain)
        return BTC_ERR_INVALID_ARGUMENT;
    return open_file(path, chain, NULL, 0, NULL, wallet_out);
}

btc_error btc_wallet_close(btc_wallet* wallet)
{
    if (!wallet)
        return BTC_OK;
    /* after an error while opening the file, the rest is still missing. SQLite undoes what isn't complete */
    const btc_error error = wallet->find_output ? commit(wallet) : BTC_OK;
    sqlite3_finalize(wallet->find_output);
    sqlite3_close(wallet->db);
    btc_free(wallet->key_hashes);
    btc_free(wallet->key_table);
    btc_mem_zero(wallet, sizeof(*wallet));
    btc_free(wallet);
    return error;
}

/* =================================== */
/* ADDRESSES */
/* =================================== */

btc_error btc_wallet_get_new_address(btc_wallet* wallet, char* address_out, size_t address_size)
{
    if (address_out && address_size > 0)
        address_out[0] = 0;
    if (!wallet || !address_out)
        return BTC_ERR_INVALID_ARGUMENT;
    char address[BTC_ADDRESS_MAX_SIZE];
    btc_error error = get_address(wallet, wallet->next_index, address, sizeof(address));
    if (error)
        return error;
    if (strlen(address) >= address_size)
        return BTC_ERR_BUFFER_TOO_SMALL;

    error = begin(wallet);
    if (error)
        return error;
    wallet->next_index++;
    error = derive_keys(wallet);
    if (!error)
        error = set_meta(wallet, "next_index", wallet->next_index);
    if (error)
        return cancel(wallet, error);
    /* nobody may see the address before this, otherwise it could be given out again after a crash */
    error = commit(wallet);
    if (!error)
        memcpy(address_out, address, strlen(address) + 1);
    return error;
}

/* everything except for the amount, which is 0 */
static btc_error describe_address(const btc_wallet* wallet, uint32_t index, btc_wallet_address* address_out)
{
    memset(address_out, 0, sizeof(*address_out));
    address_out->index = index;
    address_out->type = BTC_ADDRESS_P2WPKH;
    address_out->given_out = index < wallet->next_index;
    snprintf(address_out->path, sizeof(address_out->path), "%s/0/%" PRIu32, get_account_path(wallet->chain), index);
    return get_address(wallet, index, address_out->address, sizeof(address_out->address));
}

btc_error btc_wallet_get_addresses(btc_wallet* wallet, btc_wallet_address** addresses_out, size_t* count_out)
{
    if (!wallet || !addresses_out || !count_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *addresses_out = NULL;
    *count_out = 0;
    if (wallet->next_index == 0)
        return BTC_OK;

    btc_error error = BTC_OK;
    btc_wallet_address* list = btc_calloc(wallet->next_index, sizeof(*list));
    for (uint32_t i = 0; i < wallet->next_index && !error; i++)
        error = describe_address(wallet, i, &list[i]);
    if (!error) {
        sqlite3_stmt* statement = prepare(wallet, "SELECT key_index, sum(value) FROM outputs GROUP BY key_index");
        while (next_row(statement)) {
            uint32_t index;
            if (read_u32(statement, 0, &index) && index < wallet->next_index)
                list[index].received = sqlite3_column_int64(statement, 1);
        }
        error = finish_statement(wallet, statement);
    }
    if (error) {
        btc_free(list);
        return error;
    }
    *addresses_out = list;
    *count_out = wallet->next_index;
    return BTC_OK;
}

btc_error btc_wallet_find_address(btc_wallet* wallet, const char* address, btc_wallet_address* address_out)
{
    if (!address_out)
        return BTC_ERR_INVALID_ARGUMENT;
    memset(address_out, 0, sizeof(*address_out));
    if (!wallet || !address)
        return BTC_ERR_INVALID_ARGUMENT;

    /* compare the scripts, because the same address can also be written in capital letters */
    uint32_t index;
    cstring* script = cstr_new_sz(64);
    btc_error error = btc_address_to_script(address, wallet->chain, script);
    if (!error && !find_key_of_script(wallet, script, &index))
        error = BTC_ERR_NOT_FOUND;
    cstr_free(script, true);
    if (error)
        return error;

    btc_wallet_address found;
    error = describe_address(wallet, index, &found);
    if (error)
        return error;
    sqlite3_stmt* statement = prepare(wallet, "SELECT sum(value) FROM outputs WHERE key_index = ?");
    sqlite3_bind_int64(statement, 1, index);
    if (next_row(statement))
        found.received = sqlite3_column_int64(statement, 0); /* 0 if there are none */
    error = finish_statement(wallet, statement);
    if (!error)
        *address_out = found;
    return error;
}

/* =================================== */
/* BLOCKS */
/* =================================== */

btc_error btc_wallet_get_last_block(btc_wallet* wallet, btc_wallet_block* block_out)
{
    if (!wallet || !block_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *block_out = wallet->last_block;
    return wallet->has_last_block ? BTC_OK : BTC_ERR_NOT_FOUND;
}

uint32_t btc_wallet_get_scan_start_time(const btc_wallet* wallet)
{
    if (wallet->birthday <= SCAN_START_GAP_S)
        return 0;
    const uint64_t start = wallet->birthday - SCAN_START_GAP_S;
    return start < UINT32_MAX ? (uint32_t)start : UINT32_MAX;
}

/* If somebody pays to a key that we haven't given out, this file is older than another copy of it. So don't give out
   the keys up to this one, and look further. A payment to one of the new keys can be in the same block, even before */
static btc_error find_new_keys(btc_wallet* wallet, const vector* txs)
{
    const uint32_t old_index = wallet->next_index;
    uint32_t next_index = old_index;
    uint32_t key_count;
    do {
        key_count = wallet->key_count;
        for (size_t i = 0; i < txs->len; i++) {
            const btc_tx* tx = vector_idx(txs, i);
            for (size_t n = 0; n < tx->vout->len; n++) {
                uint32_t index;
                if (find_key_of_output(wallet, vector_idx(tx->vout, n), &index) && index >= next_index)
                    next_index = index + 1;
            }
        }
        wallet->next_index = next_index;
        const btc_error error = derive_keys(wallet);
        if (error)
            return error;
    } while (wallet->key_count != key_count);
    return next_index != old_index ? set_meta(wallet, "next_index", next_index) : BTC_OK;
}

/* does the input spend one of our outputs? */
static btc_error find_spent_output(btc_wallet* wallet, const btc_tx_in* in, bool* found_out)
{
    *found_out = false;
    if (!wallet->has_outputs)
        return BTC_OK;
    bind_hash(wallet->find_output, 1, in->prevout.hash);
    sqlite3_bind_int64(wallet->find_output, 2, in->prevout.n);
    *found_out = next_row(wallet->find_output);
    /* a valid chain can't spend it twice */
    const bool already_spent = *found_out && sqlite3_column_int(wallet->find_output, 0) != 0;
    const btc_error error = error_from_sqlite(sqlite3_reset(wallet->find_output));
    return error || !already_spent ? error : BTC_ERR_INVALID_DATA;
}

static btc_error is_relevant(btc_wallet* wallet, const btc_tx* tx, bool* relevant_out)
{
    uint32_t index;
    btc_error error = BTC_OK;
    *relevant_out = false;
    for (size_t n = 0; n < tx->vout->len && !*relevant_out; n++)
        *relevant_out = find_key_of_output(wallet, vector_idx(tx->vout, n), &index);
    /* also if it is already relevant: this finds an output that is spent twice */
    for (size_t i = 0; i < tx->vin->len && !error; i++) {
        bool found;
        error = find_spent_output(wallet, vector_idx(tx->vin, i), &found);
        *relevant_out = *relevant_out || found;
    }
    return error;
}

static btc_error store_tx(btc_wallet* wallet, uint32_t height, uint32_t timestamp, size_t position, const btc_tx* tx)
{
    uint256 txid;
    btc_tx_hash(tx, txid);
    cstring* raw = cstr_new_sz(1024);
    btc_tx_serialize(raw, tx, true);
    sqlite3_stmt* statement = prepare(wallet, "INSERT INTO txs (txid, height, position, time, raw) VALUES (?, ?, ?, ?, ?)");
    bind_hash(statement, 1, txid);
    sqlite3_bind_int64(statement, 2, height);
    sqlite3_bind_int64(statement, 3, (sqlite3_int64)position);
    sqlite3_bind_int64(statement, 4, timestamp);
    sqlite3_bind_blob64(statement, 5, raw->str, raw->len, SQLITE_STATIC);
    btc_error error = execute(wallet, statement);
    cstr_free(raw, true);

    for (size_t n = 0; n < tx->vout->len && !error; n++) {
        const btc_tx_out* out = vector_idx(tx->vout, n);
        uint32_t index;
        if (!find_key_of_output(wallet, out, &index))
            continue;
        if (out->value < 0 || out->value > MAX_MONEY)
            return BTC_ERR_INVALID_AMOUNT;
        statement = prepare(wallet, "INSERT INTO outputs (txid, n, value, key_index) VALUES (?, ?, ?, ?)");
        bind_hash(statement, 1, txid);
        sqlite3_bind_int64(statement, 2, (sqlite3_int64)n);
        sqlite3_bind_int64(statement, 3, out->value);
        sqlite3_bind_int64(statement, 4, index);
        error = execute(wallet, statement);
        wallet->has_outputs = true;
    }
    for (size_t i = 0; i < tx->vin->len && !error; i++) {
        const btc_tx_in* in = vector_idx(tx->vin, i);
        statement = prepare(wallet, "UPDATE outputs SET spent_by = ? WHERE txid = ? AND n = ?");
        bind_hash(statement, 1, txid);
        bind_hash(statement, 2, in->prevout.hash);
        sqlite3_bind_int64(statement, 3, in->prevout.n);
        error = execute(wallet, statement);
    }
    return error;
}

static btc_error store_block(btc_wallet* wallet, const btc_wallet_block* block, const vector* txs, bool* any_relevant_out)
{
    *any_relevant_out = false;
    btc_error error = find_new_keys(wallet, txs);
    for (size_t i = 0; i < txs->len && !error; i++) {
        bool relevant;
        error = is_relevant(wallet, vector_idx(txs, i), &relevant);
        if (error || !relevant)
            continue;
        *any_relevant_out = true;
        error = store_tx(wallet, block->height, block->timestamp, i, vector_idx(txs, i));
    }
    if (error)
        return error;

    sqlite3_stmt* statement = prepare(wallet, "INSERT INTO blocks (height, hash, time) VALUES (?, ?, ?)");
    sqlite3_bind_int64(statement, 1, block->height);
    bind_hash(statement, 2, block->hash);
    sqlite3_bind_int64(statement, 3, block->timestamp);
    error = execute(wallet, statement);
    if (error)
        return error;
    /* the last block stays, also if all others are undone */
    statement = prepare(wallet, "DELETE FROM blocks WHERE height < ?");
    sqlite3_bind_int64(statement, 1, (sqlite3_int64)block->height - BTC_WALLET_MAX_REORG);
    return execute(wallet, statement);
}

btc_error btc_wallet_add_block(btc_wallet* wallet, uint32_t height, const btc_block_header* header, const vector* txs)
{
    if (!wallet || !header || !txs)
        return BTC_ERR_INVALID_ARGUMENT;
    const btc_wallet_block* last = &wallet->last_block;
    if (wallet->has_last_block && (height != last->height + 1 || memcmp(header->prev_block, last->hash, BTC_HASH_LENGTH) != 0))
        return BTC_ERR_INVALID_ARGUMENT;

    btc_wallet_block block;
    block.height = height;
    block.timestamp = header->timestamp;
    btc_block_header_hash(header, block.hash);
    bool relevant;
    btc_error error = begin(wallet);
    if (error)
        return error;
    error = store_block(wallet, &block, txs, &relevant);
    if (error)
        return cancel(wallet, error);
    wallet->last_block = block;
    wallet->has_last_block = true;

    const uint64_t now = (uint64_t)time(NULL);
    const bool is_time = now < wallet->transaction_time || now - wallet->transaction_time >= MAX_TRANSACTION_TIME_S;
    return relevant || is_time ? commit(wallet) : BTC_OK;
}

/* undo all blocks from this height on */
static btc_error remove_blocks(btc_wallet* wallet, sqlite3_int64 height)
{
    btc_error error = begin(wallet);
    if (error)
        return error;
    sqlite3_stmt* statement = prepare(wallet, "DELETE FROM txs WHERE height >= ?");
    sqlite3_bind_int64(statement, 1, height);
    error = execute(wallet, statement);
    if (!error) {
        statement = prepare(wallet, "DELETE FROM blocks WHERE height >= ?");
        sqlite3_bind_int64(statement, 1, height);
        error = execute(wallet, statement);
    }
    if (!error)
        error = load_state(wallet);
    return error ? cancel(wallet, error) : commit(wallet);
}

btc_error btc_wallet_forget_blocks(btc_wallet* wallet)
{
    return wallet ? remove_blocks(wallet, 0) : BTC_ERR_INVALID_ARGUMENT;
}

btc_error btc_wallet_follow_chain(btc_wallet* wallet, uint32_t tip_height, btc_wallet_get_hash_cb get_hash, void* ctx, uint32_t* undone_out)
{
    if (undone_out)
        *undone_out = 0;
    if (!wallet || !get_hash)
        return BTC_ERR_INVALID_ARGUMENT;
    if (!wallet->has_last_block)
        return BTC_OK;

    /* the highest block that both have */
    uint32_t first = 0, common = 0;
    bool found = false, valid = true;
    sqlite3_stmt* statement = prepare(wallet, "SELECT height, hash FROM blocks ORDER BY height DESC");
    while (!found && valid && next_row(statement)) {
        uint256 hash, chain_hash;
        valid = read_u32(statement, 0, &first) && read_hash(statement, 1, hash);
        found = valid && first <= tip_height && get_hash(ctx, first, chain_hash) && memcmp(hash, chain_hash, BTC_HASH_LENGTH) == 0;
        common = first;
    }
    const btc_error error = finish_statement(wallet, statement);
    if (error || !valid)
        return error ? error : BTC_ERR_INVALID_DATA;
    const uint32_t last = wallet->last_block.height;
    if (found && (common == last || common == tip_height))
        return BTC_OK; /* the chain is longer, or it ends before our last block */
    if (undone_out)
        *undone_out = found ? last - common : last - first + 1;
    return remove_blocks(wallet, found ? (sqlite3_int64)common + 1 : 0);
}

/* =================================== */
/* MONEY */
/* =================================== */

/* the first height at which new coins from mining can't be spent yet */
static sqlite3_int64 immature_height(const btc_wallet* wallet)
{
    return (sqlite3_int64)wallet->last_block.height - COINBASE_MATURITY + 1;
}

btc_error btc_wallet_get_balance(btc_wallet* wallet, btc_wallet_balance* balance_out)
{
    if (!wallet || !balance_out)
        return BTC_ERR_INVALID_ARGUMENT;
    balance_out->available = 0;
    balance_out->immature = 0;
    sqlite3_stmt* statement = prepare(wallet, "SELECT t.position = 0 AND t.height >= ?, sum(o.value) FROM outputs o JOIN txs t ON t.txid = o.txid "
                                              "WHERE o.spent_by IS NULL GROUP BY 1");
    sqlite3_bind_int64(statement, 1, immature_height(wallet));
    btc_wallet_balance balance = {0, 0};
    while (next_row(statement))
        *(sqlite3_column_int(statement, 0) ? &balance.immature : &balance.available) = sqlite3_column_int64(statement, 1);
    const btc_error error = finish_statement(wallet, statement);
    if (!error)
        *balance_out = balance;
    return error;
}

/* room for one more element at the end of a list */
static void* grow_list(void* list, size_t count, size_t element_size)
{
    /* the size is doubled at 0, 1, 2, 4, 8, ... */
    return count & (count - 1) ? list : btc_realloc(list, (count ? 2 * count : 1) * element_size);
}

btc_error btc_wallet_get_outputs(btc_wallet* wallet, bool with_spent, btc_wallet_output** outputs_out, size_t* count_out)
{
    if (!wallet || !outputs_out || !count_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *outputs_out = NULL;
    *count_out = 0;
    sqlite3_stmt* statement = prepare(wallet, "SELECT o.txid, o.n, o.value, o.key_index, t.height, t.position, o.spent_by "
                                              "FROM outputs o JOIN txs t ON t.txid = o.txid WHERE ? OR o.spent_by IS NULL "
                                              "ORDER BY t.height, t.position, o.n");
    sqlite3_bind_int(statement, 1, with_spent);
    btc_wallet_output* list = NULL;
    size_t count = 0;
    bool valid = true;
    while (valid && next_row(statement)) {
        list = grow_list(list, count, sizeof(*list));
        btc_wallet_output* out = &list[count++];
        memset(out, 0, sizeof(*out));
        out->value = sqlite3_column_int64(statement, 2);
        out->spent = sqlite3_column_type(statement, 6) != SQLITE_NULL;
        valid = read_hash(statement, 0, out->txid) && read_u32(statement, 1, &out->n) && read_u32(statement, 3, &out->key_index) &&
                read_u32(statement, 4, &out->height) && (!out->spent || read_hash(statement, 6, out->spent_by)) &&
                out->key_index < wallet->key_count && !get_address(wallet, out->key_index, out->address, sizeof(out->address));
        out->immature = sqlite3_column_int64(statement, 5) == 0 && out->height >= immature_height(wallet);
    }
    const btc_error error = finish_statement(wallet, statement);
    if (error || !valid) {
        btc_free(list);
        return error ? error : BTC_ERR_INVALID_DATA;
    }
    *outputs_out = list;
    *count_out = count;
    return BTC_OK;
}

btc_error btc_wallet_get_transactions(btc_wallet* wallet, btc_wallet_tx** txs_out, size_t* count_out)
{
    if (!wallet || !txs_out || !count_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *txs_out = NULL;
    *count_out = 0;
    sqlite3_stmt* statement = prepare(wallet, "SELECT txid, height, time, position, (SELECT sum(value) FROM outputs WHERE txid = t.txid), "
                                              "(SELECT sum(value) FROM outputs WHERE spent_by = t.txid) FROM txs t ORDER BY height, position");
    btc_wallet_tx* list = NULL;
    size_t count = 0;
    bool valid = true;
    while (valid && next_row(statement)) {
        list = grow_list(list, count, sizeof(*list));
        btc_wallet_tx* tx = &list[count++];
        memset(tx, 0, sizeof(*tx));
        valid = read_hash(statement, 0, tx->txid) && read_u32(statement, 1, &tx->height) && read_u32(statement, 2, &tx->timestamp);
        tx->coinbase = sqlite3_column_int64(statement, 3) == 0;
        tx->received = sqlite3_column_int64(statement, 4); /* 0 if there are none */
        tx->spent = sqlite3_column_int64(statement, 5);
    }
    const btc_error error = finish_statement(wallet, statement);
    if (error || !valid) {
        btc_free(list);
        return error ? error : BTC_ERR_INVALID_DATA;
    }
    *txs_out = list;
    *count_out = count;
    return BTC_OK;
}

btc_error btc_wallet_get_transaction(btc_wallet* wallet, const uint256 txid, btc_tx** tx_out)
{
    if (!tx_out)
        return BTC_ERR_INVALID_ARGUMENT;
    *tx_out = NULL;
    if (!wallet || !txid)
        return BTC_ERR_INVALID_ARGUMENT;
    sqlite3_stmt* statement = prepare(wallet, "SELECT raw FROM txs WHERE txid = ?");
    bind_hash(statement, 1, txid);
    const bool found = next_row(statement);
    btc_tx* tx = NULL;
    if (found) {
        uint256 hash;
        const uint8_t* raw = sqlite3_column_blob(statement, 0);
        const size_t size = (size_t)sqlite3_column_bytes(statement, 0);
        size_t used = 0;
        tx = btc_tx_new();
        bool valid = raw && btc_tx_deserialize(raw, size, tx, &used, true) && used == size;
        if (valid)
            btc_tx_hash(tx, hash);
        if (!valid || memcmp(hash, txid, sizeof(hash)) != 0) {
            btc_tx_free(tx);
            tx = NULL;
        }
    }
    const btc_error error = finish_statement(wallet, statement);
    if (error || !tx) {
        btc_tx_free(tx);
        return error ? error : (found ? BTC_ERR_INVALID_DATA : BTC_ERR_NOT_FOUND);
    }
    *tx_out = tx;
    return BTC_OK;
}
