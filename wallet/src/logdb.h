/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* A file that only grows at its end. doc/logdb.md describes the format, and why it is safe.

   It contains records: a type and some bytes. Several of them form a commit. After a crash or a power failure, a commit
   is there completely or not at all, and nothing that comes before it can be damaged. The records have no keys, and
   there is no search. The application reads all of them when it opens the file, and keeps in memory what it needs:

   btc_logdb* db;
   btc_error error = btc_logdb_create("file", &db);
   if (!error)
       error = btc_logdb_add(db, 1, "hello", 5);
   if (!error)
       error = btc_logdb_commit(db);
   btc_logdb_close(db);

   This isn't a part of the public interface. LIBBTC_TEST_API is only for the unit tests */

#ifndef __LIBBTC_WALLET_LOGDB_H__
#define __LIBBTC_WALLET_LOGDB_H__

#include <btc/btc.h>
#include <btc/error.h>

#include "internal.h"

typedef struct btc_logdb_ btc_logdb;

//! data is only valid until the function returns. An error stops the reading, and is returned
typedef btc_error (*btc_logdb_record_cb)(void* ctx, uint8_t type, const uint8_t* data, size_t size);

//! A new file that only its owner can read, not on Windows. It is empty until the first commit, and can't be opened
//! before. After an error in the first commit, the caller has to delete it.
//! BTC_ERR_FILE_EXISTS, BTC_ERR_FILE, BTC_ERR_RANDOM. db_out is NULL after an error, also for the next function
LIBBTC_TEST_API btc_error btc_logdb_create(const char* path, btc_logdb** db_out);

//! Lock an existing file until btc_logdb_close, and check its first bytes. Call btc_logdb_read next.
//! - BTC_ERR_FILE: it doesn't exist or can't be used
//! - BTC_ERR_FILE_IN_USE: it is still open somewhere else after half a second, also in the same program
//! - BTC_ERR_INVALID_DATA: it has another format, or the first bytes are damaged
//! - BTC_ERR_NEWER_VERSION
LIBBTC_TEST_API btc_error btc_logdb_open(const char* path, btc_logdb** db_out);

//! Read all records from the disk, also again after an error. Forgets the added records.
//! incomplete_out: there is something behind the last commit that isn't one. This comes from a crash while it was
//! written. In theory, it can also be a damaged last commit. The next commit replaces it.
//! BTC_ERR_INVALID_DATA: the file is damaged at another place. It isn't changed, and nothing can be written.
//! Has to be called once after btc_logdb_open, before the first commit
LIBBTC_TEST_API btc_error btc_logdb_read(btc_logdb* db, btc_logdb_record_cb callback, void* ctx, bool* incomplete_out);

//! only the records of the first commit
LIBBTC_TEST_API btc_error btc_logdb_read_first(btc_logdb* db, btc_logdb_record_cb callback, void* ctx);

//! Add a record to the next commit, only in memory. BTC_ERR_FILE: the commit is too large, nothing was added
LIBBTC_TEST_API btc_error btc_logdb_add(btc_logdb* db, uint8_t type, const void* data, size_t size);

//! Write the added records, and wait until they are on the disk. Nothing happens if there are none.
//! After an error (BTC_ERR_FILE), the records are gone, and the file is the same as before. Only if the disk is broken, it
//! can also contain the commit, so better call btc_logdb_read. If the system couldn't say what is on the disk, nothing
//! else can be written before the file is opened again
LIBBTC_TEST_API btc_error btc_logdb_commit(btc_logdb* db);

//! forget the added records
LIBBTC_TEST_API void btc_logdb_discard(btc_logdb* db);

//! Forget the added records, unlock the file and free the memory. NULL is allowed
LIBBTC_TEST_API void btc_logdb_close(btc_logdb* db);

/* The functions of the system, so that the tests can let them fail. fd is the file, or its directory for sync.
   They return false after an error */
typedef struct btc_logdb_system_ {
    bool (*write)(int fd, const uint8_t* data, size_t size);
    bool (*truncate)(int fd, size_t size);
    bool (*sync)(int fd);
    size_t max_file_size;
} btc_logdb_system;

LIBBTC_TEST_API const btc_logdb_system* btc_logdb_get_system(void);
//! for all files, NULL for the default. Only for tests
LIBBTC_TEST_API void btc_logdb_set_system(const btc_logdb_system* system);

#endif // __LIBBTC_WALLET_LOGDB_H__
