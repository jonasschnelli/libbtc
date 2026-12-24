/*

 The MIT License (MIT)

 Copyright (c) 2015 Douglas J. Bakkum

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

/* getentropy and O_CLOEXEC are not part of C. Without this, Linux hides them in strict C99, and a child
   process would inherit the open file. Has to be the first line of code. */
#define _DEFAULT_SOURCE 1

#include <btc/random.h>

#include <btc/memory.h>

#include "random_internal.h"

#ifdef _WIN32
#include <windows.h>
/* after windows.h */
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(HAVE_GETRANDOM) || defined(HAVE_SYS_RANDOM_H)
#include <sys/random.h>
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#endif

static void btc_random_init_internal(void);
static bool btc_random_bytes_internal(uint8_t* buf, uint32_t len, const uint8_t update_seed);

static const btc_rnd_mapper default_rnd_mapper = {btc_random_init_internal, btc_random_bytes_internal};
static btc_rnd_mapper current_rnd_mapper = {btc_random_init_internal, btc_random_bytes_internal};

void btc_rnd_set_mapper_default(void)
{
    current_rnd_mapper = default_rnd_mapper;
}

void btc_rnd_set_mapper(const btc_rnd_mapper mapper)
{
    current_rnd_mapper = mapper;
}

void btc_random_init(void)
{
    current_rnd_mapper.btc_random_init();
}

bool btc_random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    return current_rnd_mapper.btc_random_bytes(buf, len, update_seed);
}

static void btc_random_init_internal(void) {}

#ifndef _WIN32
bool btc_random_read_device(const char* path, uint8_t* buf, size_t len)
{
    /* read unbuffered, stdio would keep a copy of the random data on the heap */
    int fd;
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    size_t done = 0;
    struct stat info;
    /* in a chroot or container that is set up wrongly, it could be a normal file with fixed content */
    if (fd >= 0 && fstat(fd, &info) == 0 && S_ISCHR(info.st_mode)) {
        while (done < len) {
            const ssize_t r = read(fd, buf + done, len - done);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
            done += (size_t)r;
        }
    }
    if (fd >= 0)
        close(fd);
    if (done != len || fd < 0) {
        btc_mem_zero(buf, len);
        return false;
    }
    return true;
}

#ifndef RANDOM_DEVICE
/* Both functions wait until the system has collected enough entropy after booting. Reading /dev/urandom
   doesn't do that on Linux, so its first numbers can be predictable. */
static bool random_from_system(uint8_t* buf, size_t len)
{
#if defined(HAVE_GETRANDOM) || defined(HAVE_GETENTROPY)
    size_t done = 0;
    while (done < len) {
        /* the limit of getentropy. Up to this size, a signal can't interrupt getrandom either */
        const size_t part = len - done < 256 ? len - done : 256;
#ifdef HAVE_GETRANDOM
        const ssize_t r = getrandom(buf + done, part, 0);
#else
        const ssize_t r = getentropy(buf + done, part) == 0 ? (ssize_t)part : -1;
#endif
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return false;
        done += (size_t)r;
    }
    return true;
#else
    (void)buf;
    (void)len;
    return false;
#endif
}
#endif
#endif

/* never returns true unless all len bytes have been filled by the system RNG */
static bool btc_random_bytes_internal(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)update_seed; // unused
#if defined(_WIN32)
    if (len > 0 && BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        btc_mem_zero(buf, len);
        return false;
    }
    return true;
#elif defined(RANDOM_DEVICE)
    return btc_random_read_device(RANDOM_DEVICE, buf, len);
#else
    /* the kernel can be older than the C library, then it doesn't know the function */
    return random_from_system(buf, len) || btc_random_read_device("/dev/urandom", buf, len);
#endif
}
