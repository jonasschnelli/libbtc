/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Helpers for the source files of btc_wallet */

#ifndef __LIBBTC_WALLET_UTILS_H__
#define __LIBBTC_WALLET_UTILS_H__

/* The file that includes this has to define _DEFAULT_SOURCE in the first line of code: fileno and
   fdatasync are part of POSIX, Linux hides them in strict C99 */
#include <search.h>
#include <stdio.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN 1
#include <windows.h>

#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include <btc/btc.h>
#include <btc/buffer.h>
#include <btc/serialize.h>

/* write everything to the disk, and wait until it is there */
static inline bool file_commit(FILE* file)
{
    if (!file || fflush(file) != 0) /* harmless if redundantly called */
        return false;
#ifdef _WIN32
    return FlushFileBuffers((HANDLE)_get_osfhandle(_fileno(file))) != 0;
#elif defined(__linux__) || defined(__NetBSD__)
    return fdatasync(fileno(file)) == 0;
#else
#ifdef F_FULLFSYNC
    /* on macOS, fsync leaves the data in the cache of the disk. Not every file system supports this */
    if (fcntl(fileno(file), F_FULLFSYNC, 0) != -1)
        return true;
#endif
    return fsync(fileno(file)) == 0;
#endif
}

/* always matches the root node, the first one tdelete looks at */
static inline int tree_match_any(const void* a, const void* b)
{
    (void)a;
    (void)b;
    return 0;
}

/* substitute for the GNU only tdestroy: removes all nodes of a tsearch tree
   and calls freekey (may be NULL) for each key */
static inline void tree_destroy(void* root, void (*freekey)(void*))
{
    /* POSIX only guarantees that a node starts with the key pointer, the rest
       of the node (and its allocator) is private to the C library. So let the
       library remove the nodes, always the root, until the tree is empty. */
    while (root) {
        void* key = *(void**)root;
        tdelete(key, &root, tree_match_any);
        if (freekey)
            freekey(key);
    }
}

/* like deser_varlen, but reads from a file */
static inline bool read_varlen(uint32_t* len_out, FILE* file)
{
    unsigned char data[1 + sizeof(uint64_t)];

    *len_out = 0;
    if (fread(data, 1, 1, file) != 1)
        return false;

    /* the first byte is the value, or tells the size of the number that follows it */
    const size_t size = data[0] < 253 ? 0 : (size_t)2 << (data[0] - 253);
    if (size && fread(data + 1, size, 1, file) != 1)
        return false;

    struct const_buffer buf = {data, 1 + size};
    return deser_varlen(len_out, &buf);
}

#endif // __LIBBTC_WALLET_UTILS_H__
