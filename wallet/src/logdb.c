/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* doc/logdb.md has the format and the reasons for it */

/* flock, fsync and O_CLOEXEC aren't part of C, Linux hides them in strict C99. Has to be the first line of code */
#define _DEFAULT_SOURCE 1

#include "logdb.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN 1
#include <windows.h>

#include <io.h>
#else
#include <sys/file.h>
#include <unistd.h>
#endif

#include <btc/cstr.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/serialize.h>
#include <btc/sha2.h>

#include "crypto_common.h"

/* the last bytes show if a program has converted the file as if it was text */
static const uint8_t FILE_MAGIC[8] = {'l', 'o', 'g', 'd', 'b', '\r', '\n', 0x1a};
/* Only changes if older versions can't read the file any more. A new type of record isn't a reason */
static const uint32_t FILE_VERSION = 1;

#define SALT_SIZE 12
#define CHECKSUM_SIZE 8
#define FILE_HEADER_SIZE 32  /* magic, version, salt, checksum */
#define COMMIT_HEADER_SIZE 24 /* number, length, checksum of the content, checksum of the header */
#define RECORD_HEADER_SIZE 5 /* type, length */

/* the first commit can contain a secret, and a buffer that grows leaves copies in the memory */
#define FIRST_BUFFER_SIZE 4096

/* another program could be closing the file right now */
static const int LOCK_ATTEMPTS = 50;
static const int LOCK_DELAY_MS = 10;

struct btc_logdb_ {
    int fd;
    char* directory; /* only for a new file, until it is on the disk */
    uint8_t salt[SALT_SIZE];

    size_t end;       /* of the last complete commit, 0 in a new file */
    uint32_t count;   /* of the commits */
    bool is_read;     /* without this, nobody knows where the next commit belongs */
    bool has_rest;    /* there could be something behind the end */
    bool sync_failed; /* never write again */

    cstring* buffer; /* what the next commit writes. Starts with space for the headers */
};

/* =================================== */
/* SYSTEM */
/* =================================== */

static bool write_all(int fd, const uint8_t* data, size_t size)
{
    while (size > 0) {
#ifdef _WIN32
        const int written = _write(fd, data, (unsigned int)size);
#else
        const ssize_t written = write(fd, data, size);
#endif
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return false;
        data += written;
        size -= (size_t)written;
    }
    return true;
}

static bool truncate_file(int fd, size_t size)
{
#ifdef _WIN32
    return _chsize_s(fd, (__int64)size) == 0;
#else
    return ftruncate(fd, (off_t)size) == 0;
#endif
}

/* wait until everything is on the disk, not only in the memory of the system */
static bool sync_file(int fd)
{
#ifdef _WIN32
    return FlushFileBuffers((HANDLE)_get_osfhandle(fd)) != 0;
#else
#ifdef F_FULLFSYNC
    /* on macOS, fsync leaves the data in the cache of the disk. Not every file system supports this */
    if (fcntl(fd, F_FULLFSYNC, 0) != -1)
        return true;
#endif
    return fsync(fd) == 0;
#endif
}

static const btc_logdb_system default_system = {write_all, truncate_file, sync_file, (size_t)1 << 30};
static const btc_logdb_system* current_system = &default_system;

const btc_logdb_system* btc_logdb_get_system(void)
{
    return current_system;
}

void btc_logdb_set_system(const btc_logdb_system* system)
{
    current_system = system ? system : &default_system;
}

static int open_file(const char* path, bool create)
{
#ifdef _WIN32
    return _open(path, _O_RDWR | _O_BINARY | _O_NOINHERIT | (create ? _O_CREAT | _O_EXCL : 0), _S_IREAD | _S_IWRITE);
#else
    /* another program that is started in the meantime must not inherit the lock */
    return open(path, O_RDWR | O_CLOEXEC | (create ? O_CREAT | O_EXCL : 0), S_IRUSR | S_IWUSR);
#endif
}

static void close_file(int fd)
{
#ifdef _WIN32
    _close(fd);
#else
    close(fd);
#endif
}

/* An exclusive lock, without waiting. The system removes it when the file is closed, also after a crash */
static btc_error try_lock(int fd)
{
#ifdef _WIN32
    /* Windows really refuses to read and write what is locked, and the file should be readable for a backup. So this is
       one byte far behind the end, like SQLite does it */
    OVERLAPPED place;
    memset(&place, 0, sizeof(place));
    place.OffsetHigh = 0x40000000;
    if (LockFileEx((HANDLE)_get_osfhandle(fd), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &place))
        return BTC_OK;
    return GetLastError() == ERROR_LOCK_VIOLATION ? BTC_ERR_FILE_IN_USE : BTC_ERR_FILE;
#else
    /* Not fcntl: such a lock doesn't stop the same process, and disappears when it closes any other handle of the file */
    if (flock(fd, LOCK_EX | LOCK_NB) == 0)
        return BTC_OK;
    return errno == EWOULDBLOCK || errno == EINTR ? BTC_ERR_FILE_IN_USE : BTC_ERR_FILE;
#endif
}

static btc_error lock_file(int fd)
{
    btc_error error = try_lock(fd);
    for (int i = 1; i < LOCK_ATTEMPTS && error == BTC_ERR_FILE_IN_USE; i++) {
#ifdef _WIN32
        Sleep((DWORD)LOCK_DELAY_MS);
#else
        usleep((useconds_t)LOCK_DELAY_MS * 1000);
#endif
        error = try_lock(fd);
    }
    return error;
}

/* While this program was waiting for the lock, another one could have replaced the file */
static bool has_path(int fd, const char* path)
{
#ifdef _WIN32
    (void)fd;
    (void)path;
    return true; /* an open file can't be replaced */
#else
    struct stat by_fd, by_path;
    return fstat(fd, &by_fd) == 0 && stat(path, &by_path) == 0 && by_fd.st_dev == by_path.st_dev && by_fd.st_ino == by_path.st_ino;
#endif
}

static btc_error open_locked(const char* path, int* fd_out)
{
    for (int i = 0; i < LOCK_ATTEMPTS; i++) {
        const int fd = open_file(path, false);
        if (fd < 0)
            return BTC_ERR_FILE;
        const btc_error error = lock_file(fd);
        if (!error && has_path(fd, path)) {
            *fd_out = fd;
            return BTC_OK;
        }
        close_file(fd);
        if (error)
            return error;
    }
    return BTC_ERR_FILE_IN_USE;
}

static bool seek(int fd, size_t position)
{
#ifdef _WIN32
    return _lseeki64(fd, (__int64)position, SEEK_SET) >= 0;
#else
    return lseek(fd, (off_t)position, SEEK_SET) >= 0;
#endif
}

static bool get_file_size(int fd, uint64_t* size_out)
{
#ifdef _WIN32
    const __int64 size = _lseeki64(fd, 0, SEEK_END);
#else
    const off_t size = lseek(fd, 0, SEEK_END);
#endif
    *size_out = size < 0 ? 0 : (uint64_t)size;
    return size >= 0;
}

/* The first bytes of the file, at least one. The result has to be freed with free_data */
static uint8_t* read_start(int fd, size_t size)
{
    uint8_t* data = btc_malloc(size);
    size_t done = 0;
    bool ok = seek(fd, 0);
    while (ok && done < size) {
#ifdef _WIN32
        const int count = _read(fd, data + done, (unsigned int)(size - done));
#else
        const ssize_t count = read(fd, data + done, size - done);
#endif
        if (count < 0 && errno == EINTR)
            continue;
        ok = count > 0;
        done += ok ? (size_t)count : 0;
    }
    if (!ok) {
        btc_mem_zero(data, size);
        btc_free(data);
        return NULL;
    }
    return data;
}

/* the first commit can contain a secret */
static void free_data(uint8_t* data, size_t size)
{
    if (data)
        btc_mem_zero(data, size);
    btc_free(data);
}

/* a new file is only safe if its name is on the disk too */
static bool sync_directory(const char* directory)
{
#ifdef _WIN32
    (void)directory; /* not possible, and NTFS has a journal for this */
    return true;
#else
    const int fd = open(directory, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return true; /* files can be created in a directory that nobody can read */
    errno = 0;
    /* some file systems can't do this for a directory */
    const bool ok = current_system->sync(fd) || errno == EINVAL || errno == ENOTSUP;
    close(fd);
    return ok;
#endif
}

/* =================================== */
/* CHECKSUMS */
/* =================================== */

/* The salt is different in each file. So old data of another file never looks valid here, and nobody can prepare a
   record that looks like a commit */
static void calculate_checksum(const uint8_t salt[SALT_SIZE], const uint8_t* header, size_t header_size, const uint8_t* content, size_t size, uint8_t checksum_out[CHECKSUM_SIZE])
{
    uint8_t hash[BTC_SHA256_DIGEST_LENGTH];
    btc_sha256_ctx ctx;
    btc_sha256_init(&ctx);
    btc_sha256_update(&ctx, salt, SALT_SIZE);
    btc_sha256_update(&ctx, header, header_size);
    btc_sha256_update(&ctx, content, size);
    btc_sha256_final(&ctx, hash);
    memcpy(checksum_out, hash, CHECKSUM_SIZE);
}

static void write_file_header(const btc_logdb* db, uint8_t header_out[FILE_HEADER_SIZE])
{
    uint8_t hash[BTC_SHA256_DIGEST_LENGTH];
    memcpy(header_out, FILE_MAGIC, sizeof(FILE_MAGIC));
    write_le32(header_out + 8, FILE_VERSION);
    memcpy(header_out + 12, db->salt, SALT_SIZE);
    btc_sha256_raw(header_out, 24, hash);
    memcpy(header_out + 24, hash, CHECKSUM_SIZE);
}

static btc_error read_file_header(btc_logdb* db, const uint8_t header[FILE_HEADER_SIZE])
{
    uint8_t hash[BTC_SHA256_DIGEST_LENGTH];
    btc_sha256_raw(header, 24, hash);
    if (memcmp(header, FILE_MAGIC, sizeof(FILE_MAGIC)) != 0 || memcmp(header + 24, hash, CHECKSUM_SIZE) != 0)
        return BTC_ERR_INVALID_DATA;
    /* these 32 bytes stay the same in all versions, so this is really a newer one */
    const uint32_t version = read_le32(header + 8);
    if (version != FILE_VERSION)
        return version > FILE_VERSION ? BTC_ERR_NEWER_VERSION : BTC_ERR_INVALID_DATA;
    memcpy(db->salt, header + 12, SALT_SIZE);
    return BTC_OK;
}

/* the content follows directly after the header */
static void write_commit_header(const btc_logdb* db, uint8_t header_out[COMMIT_HEADER_SIZE], uint32_t number, uint32_t size)
{
    write_le32(header_out, number);
    write_le32(header_out + 4, size);
    calculate_checksum(db->salt, header_out, 8, header_out + COMMIT_HEADER_SIZE, size, header_out + 8);
    calculate_checksum(db->salt, header_out, 16, NULL, 0, header_out + 16);
}

/* false if the header is damaged or incomplete. That doesn't say anything about the content */
static bool read_commit_header(const btc_logdb* db, const uint8_t* data, size_t size, uint32_t* number_out, uint32_t* content_size_out)
{
    uint8_t checksum[CHECKSUM_SIZE];
    if (size < COMMIT_HEADER_SIZE)
        return false;
    calculate_checksum(db->salt, data, 16, NULL, 0, checksum);
    if (memcmp(checksum, data + 16, CHECKSUM_SIZE) != 0)
        return false;
    *number_out = read_le32(data);
    *content_size_out = read_le32(data + 4);
    return true;
}

/* The commit with this number, if it is complete. data starts with its header */
static bool find_content(const btc_logdb* db, const uint8_t* data, size_t size, uint32_t number, const uint8_t** content_out, size_t* content_size_out)
{
    uint8_t checksum[CHECKSUM_SIZE];
    uint32_t found_number, content_size;
    if (!read_commit_header(db, data, size, &found_number, &content_size) || found_number != number || content_size > size - COMMIT_HEADER_SIZE)
        return false;
    calculate_checksum(db->salt, data, 8, data + COMMIT_HEADER_SIZE, content_size, checksum);
    *content_out = data + COMMIT_HEADER_SIZE;
    *content_size_out = content_size;
    return memcmp(checksum, data + 8, CHECKSUM_SIZE) == 0;
}

/* Is there the header of a commit after this number, at any position? The content doesn't matter. A commit is only written
   when the one before is on the disk, so then it isn't the result of a crash that this one is missing */
static bool has_later_commit(const btc_logdb* db, const uint8_t* data, size_t size, uint32_t number)
{
    for (; size >= COMMIT_HEADER_SIZE; data++, size--) {
        uint32_t found_number = read_le32(data), content_size;
        /* so that almost no checksum has to be calculated: there isn't enough space for more commits */
        if (found_number <= number || found_number - number > current_system->max_file_size / COMMIT_HEADER_SIZE)
            continue;
        if (read_commit_header(db, data, size, &found_number, &content_size))
            return true;
    }
    return false;
}

/* =================================== */
/* READING */
/* =================================== */

/* the checksum of the content is right, but it could still have been written by a wrong program */
static btc_error read_records(const uint8_t* data, size_t size, btc_logdb_record_cb callback, void* ctx)
{
    btc_error error = size > 0 ? BTC_OK : BTC_ERR_INVALID_DATA;
    while (size > 0 && !error) {
        if (size < RECORD_HEADER_SIZE || read_le32(data + 1) > size - RECORD_HEADER_SIZE)
            return BTC_ERR_INVALID_DATA;
        const size_t record_size = read_le32(data + 1);
        error = callback(ctx, data[0], data + RECORD_HEADER_SIZE, record_size);
        data += RECORD_HEADER_SIZE + record_size;
        size -= RECORD_HEADER_SIZE + record_size;
    }
    return error;
}

static btc_error read_commits(btc_logdb* db, const uint8_t* data, size_t size, btc_logdb_record_cb callback, void* ctx)
{
    size_t position = FILE_HEADER_SIZE;
    uint32_t count = 0;
    while (position < size) {
        const uint8_t* content;
        size_t content_size;
        if (!find_content(db, data + position, size - position, count + 1, &content, &content_size))
            break;
        const btc_error error = read_records(content, content_size, callback, ctx);
        if (error)
            return error;
        count++;
        position += COMMIT_HEADER_SIZE + content_size;
    }
    /* the first commit was already complete before anybody could use the file */
    if (count == 0 || has_later_commit(db, data + position, size - position, count + 1))
        return BTC_ERR_INVALID_DATA;
    db->end = position;
    db->count = count;
    db->has_rest = position < size;
    return BTC_OK;
}

btc_error btc_logdb_read(btc_logdb* db, btc_logdb_record_cb callback, void* ctx, bool* incomplete_out)
{
    uint64_t size;
    *incomplete_out = false;
    btc_logdb_discard(db);
    db->is_read = false;
    if (!get_file_size(db->fd, &size))
        return BTC_ERR_FILE;
    if (size < FILE_HEADER_SIZE || size > current_system->max_file_size)
        return BTC_ERR_INVALID_DATA;
    uint8_t* data = read_start(db->fd, (size_t)size);
    if (!data)
        return BTC_ERR_FILE;
    const btc_error error = read_commits(db, data, (size_t)size, callback, ctx);
    free_data(data, (size_t)size);
    if (error)
        return error;
    btc_logdb_discard(db); /* the space for the headers depends on the number of commits */
    db->is_read = true;
    *incomplete_out = db->has_rest;
    return BTC_OK;
}

btc_error btc_logdb_read_first(btc_logdb* db, btc_logdb_record_cb callback, void* ctx)
{
    /* first the header, to know the size */
    const size_t start_size = FILE_HEADER_SIZE + COMMIT_HEADER_SIZE;
    uint64_t file_size;
    uint32_t number = 0, content_size = 0;
    if (!get_file_size(db->fd, &file_size))
        return BTC_ERR_FILE;
    if (file_size < start_size || file_size > current_system->max_file_size)
        return BTC_ERR_INVALID_DATA;
    uint8_t* data = read_start(db->fd, start_size);
    if (!data)
        return BTC_ERR_FILE;
    const bool valid = read_commit_header(db, data + FILE_HEADER_SIZE, COMMIT_HEADER_SIZE, &number, &content_size);
    free_data(data, start_size);
    if (!valid || content_size > file_size - start_size)
        return BTC_ERR_INVALID_DATA;

    const uint8_t* content;
    size_t found_size;
    const size_t size = start_size + content_size;
    data = read_start(db->fd, size);
    if (!data)
        return BTC_ERR_FILE;
    btc_error error = BTC_ERR_INVALID_DATA;
    if (find_content(db, data + FILE_HEADER_SIZE, size - FILE_HEADER_SIZE, 1, &content, &found_size))
        error = read_records(content, found_size, callback, ctx);
    free_data(data, size);
    return error;
}

/* =================================== */
/* WRITING */
/* =================================== */

/* the space for the headers in the buffer. The first commit also writes the header of the file */
static size_t get_headers_size(const btc_logdb* db)
{
    return (db->count == 0 ? FILE_HEADER_SIZE : 0) + COMMIT_HEADER_SIZE;
}

void btc_logdb_discard(btc_logdb* db)
{
    btc_mem_zero(db->buffer->str, db->buffer->len);
    cstr_resize(db->buffer, get_headers_size(db));
}

btc_error btc_logdb_add(btc_logdb* db, uint8_t type, const void* data, size_t size)
{
    const size_t max_size = current_system->max_file_size;
    if (size > max_size || db->buffer->len + RECORD_HEADER_SIZE > max_size - size)
        return BTC_ERR_FILE;
    ser_bytes(db->buffer, &type, 1);
    ser_u32(db->buffer, (uint32_t)size);
    ser_bytes(db->buffer, data, size);
    return BTC_OK;
}

static btc_error write_commit(btc_logdb* db)
{
    const size_t headers_size = get_headers_size(db);
    const size_t size = db->buffer->len;
    uint8_t* data = (uint8_t*)db->buffer->str;
    if (!db->is_read || db->sync_failed || db->end + size > current_system->max_file_size)
        return BTC_ERR_FILE;
    /* It isn't necessary to wait for the disk here. If parts of the rest appear again after a crash, they never contain a
       later commit than this one */
    if (db->has_rest && !current_system->truncate(db->fd, db->end))
        return BTC_ERR_FILE;
    db->has_rest = false;

    if (db->count == 0)
        write_file_header(db, data);
    write_commit_header(db, data + headers_size - COMMIT_HEADER_SIZE, db->count + 1, (uint32_t)(size - headers_size));
    const bool written = seek(db->fd, db->end) && current_system->write(db->fd, data, size);
    if (!written || !current_system->sync(db->fd) || (db->directory && !sync_directory(db->directory))) {
        /* After an error of sync, Linux can forget what it hasn't written. A second attempt would be successful then,
           although the data is lost. So this handle never writes again */
        db->sync_failed = written;
        db->has_rest = !current_system->truncate(db->fd, db->end);
        return BTC_ERR_FILE;
    }
    db->end += size;
    db->count++;
    btc_free(db->directory);
    db->directory = NULL;
    return BTC_OK;
}

btc_error btc_logdb_commit(btc_logdb* db)
{
    if (db->buffer->len == get_headers_size(db))
        return BTC_OK;
    const btc_error error = write_commit(db);
    btc_logdb_discard(db);
    return error;
}

/* =================================== */
/* OPEN AND CLOSE */
/* =================================== */

static btc_logdb* new_logdb(int fd)
{
    btc_logdb* db = btc_calloc(1, sizeof(*db));
    db->fd = fd;
    db->buffer = cstr_new_sz(FIRST_BUFFER_SIZE);
    btc_logdb_discard(db); /* reserves the space for the headers */
    return db;
}

/* The directory of a file */
static char* copy_directory(const char* path)
{
    const char* end = strrchr(path, '/');
    const char* directory = end ? path : ".";
    size_t length = end ? (size_t)(end - path) : 1;
    if (length == 0)
        length = 1; /* "/file" */
    char* copy = btc_calloc(length + 1, 1);
    memcpy(copy, directory, length);
    return copy;
}

btc_error btc_logdb_create(const char* path, btc_logdb** db_out)
{
    *db_out = NULL;
    uint8_t salt[SALT_SIZE];
    if (!btc_random_bytes(salt, sizeof(salt), 0))
        return BTC_ERR_RANDOM;
    const int fd = open_file(path, true);
    if (fd < 0)
        return errno == EEXIST ? BTC_ERR_FILE_EXISTS : BTC_ERR_FILE;
    const btc_error error = lock_file(fd);
    if (error) {
        close_file(fd);
        remove(path);
        return error;
    }
    btc_logdb* db = new_logdb(fd);
    db->directory = copy_directory(path);
    db->is_read = true;
    memcpy(db->salt, salt, sizeof(salt));
    *db_out = db;
    return BTC_OK;
}

btc_error btc_logdb_open(const char* path, btc_logdb** db_out)
{
    *db_out = NULL;
    int fd;
    btc_error error = open_locked(path, &fd);
    if (error)
        return error;
    btc_logdb* db = new_logdb(fd);
    uint64_t size;
    if (!get_file_size(fd, &size))
        error = BTC_ERR_FILE;
    else if (size < FILE_HEADER_SIZE)
        error = BTC_ERR_INVALID_DATA;
    else {
        uint8_t* header = read_start(fd, FILE_HEADER_SIZE);
        error = header ? read_file_header(db, header) : BTC_ERR_FILE;
        free_data(header, FILE_HEADER_SIZE);
    }
    if (error) {
        btc_logdb_close(db);
        return error;
    }
    *db_out = db;
    return BTC_OK;
}

void btc_logdb_close(btc_logdb* db)
{
    if (!db)
        return;
    btc_mem_zero(db->buffer->str, db->buffer->len);
    cstr_free(db->buffer, true);
    btc_free(db->directory);
    close_file(db->fd);
    btc_free(db);
}
