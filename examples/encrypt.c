/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

/* Encrypt data with a password: scrypt makes a key from it, ChaCha20-Poly1305 encrypts */

#include <btc/chacha20poly1305.h>
#include <btc/memory.h>
#include <btc/random.h>
#include <btc/scrypt.h>

#include <stdio.h>
#include <string.h>

/* [encrypt] */
/* The result is the salt (16 bytes), the encrypted data, and the tag (16 bytes) */
enum { SALT_SIZE = 16,
       OVERHEAD = SALT_SIZE + BTC_CHACHA20POLY1305_TAG_LENGTH };

static bool make_key(const char* password, const uint8_t* salt, uint8_t* key)
{
    /* needs 128 MB of memory for a moment. Use less on a small device, but as much as possible */
    return btc_scrypt((const uint8_t*)password, strlen(password), salt, SALT_SIZE, 131072, 8, 1, key, BTC_CHACHA20POLY1305_KEY_LENGTH);
}

/* The nonce can be zero, because the salt is different each time, and so is the key. It must never be used twice with the
   same key */
static const uint8_t NONCE[BTC_CHACHA20POLY1305_NONCE_LENGTH] = {0};

/* out needs room for size + OVERHEAD bytes */
static bool encrypt(const char* password, const uint8_t* data, size_t size, uint8_t* out)
{
    uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH];
    bool ok = btc_random_bytes(out, SALT_SIZE, 0) && make_key(password, out, key) &&
              btc_chacha20poly1305_encrypt(key, NONCE, NULL, 0, data, size, out + SALT_SIZE);
    btc_mem_zero(key, sizeof(key));
    return ok;
}

/* out needs room for size - OVERHEAD bytes. Returns false if the password is wrong, or if somebody has changed the data */
static bool decrypt(const char* password, const uint8_t* encrypted, size_t size, uint8_t* out)
{
    uint8_t key[BTC_CHACHA20POLY1305_KEY_LENGTH];
    bool ok = size >= OVERHEAD && make_key(password, encrypted, key) &&
              btc_chacha20poly1305_decrypt(key, NONCE, NULL, 0, encrypted + SALT_SIZE, size - SALT_SIZE, out);
    btc_mem_zero(key, sizeof(key));
    return ok;
}
/* [encrypt] */

int main(void)
{
    static const char* secret = "the secret text";
    uint8_t encrypted[64];
    uint8_t decrypted[64] = {0};
    const size_t size = strlen(secret);

    bool ok = encrypt("correct horse", (const uint8_t*)secret, size, encrypted);
    if (ok)
        printf("%u bytes are %u bytes now\n", (unsigned int)size, (unsigned int)(size + OVERHEAD));

    ok = ok && decrypt("correct horse", encrypted, size + OVERHEAD, decrypted);
    if (ok)
        printf("decrypted: %s\n", (const char*)decrypted);

    const bool wrong = decrypt("wrong horse", encrypted, size + OVERHEAD, decrypted);
    printf("wrong password: %s\n", wrong ? "accepted" : "refused");
    return ok && !wrong ? 0 : 1;
}
