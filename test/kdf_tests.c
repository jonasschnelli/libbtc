/**********************************************************************
 * Copyright (c) 2026 libbtc developers                               *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/pbkdf2.h>
#include <btc/scrypt.h>

#include <string.h>

#include <btc/memory.h>

#include "alloc_count.h"
#include "utest.h"

#define ARRAYLEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_LEN 200

struct pbkdf2_vector {
    const char* password;
    const char* salt;
    uint32_t iterations;
    size_t len;
    const char* result;
};

struct scrypt_vector {
    const char* password;
    const char* salt;
    uint64_t n;
    uint32_t r;
    uint32_t p;
    size_t len;
    const char* result;
};

/* The first two are from RFC 7914. The others were calculated with OpenSSL, for keys and results around the size of a
   block of SHA-256 */
static const struct pbkdf2_vector pbkdf2_sha256_vectors[] = {
    {"passwd", "salt", 1, 64,
     "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef31"
     "7c71b845b1e30bd509112041d3a19783"},
    {"Password", "NaCl", 80000, 64,
     "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b317"
     "6a272bdebba1d078478f62b397f33c8d"},
    {"", "", 1, 1,
     "f7"},
    {"0123456789012345678901234567890123456789012345678901234567890123", "s", 2, 31,
     "b560ebf676fe4f0485cac54e42f7868125b6353f0714af88096a514f26c429"},
    {"01234567890123456789012345678901234567890123456789012345678901234", "salt", 3, 33,
     "5645de96f95362715ab4d6abcf7b3d5fedbf3a6f4279ec266017614fac9a5aa81f"},
    {"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", "0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", 7, 100,
     "d41c4fc83b60bb6f3c3e560c72d0a1c75eee62bb1a2f52006360819e695876d325a46dd6a941d06397f2916b792b7f91"
     "0f8c227f8b48363e65ea76939b462f89a1a7624545e822e90a1f370545bb8fc761817962d5a00dedb5408d456c19a5af"
     "26e247cd"}};

/* The first two are the seed of the words in BIP84, and the first vector of BIP39. The others are from OpenSSL */
static const struct pbkdf2_vector pbkdf2_sha512_vectors[] = {
    {"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "mnemonic", 2048, 64,
     "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c4"
     "3daea6690f20ad3d8d48b2d2ce9e38e4"},
    {"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "mnemonicTREZOR", 2048, 64,
     "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141"
     "630c7a3c4ab7c81b2f001698e7463b04"},
    {"", "", 1, 1,
     "6d"},
    {"01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567", "s", 2, 63,
     "cf5b246b71c802ac66417601db14346b479e7f74ab41c535eeb6ff41339d16450eaaaade33d2e305f0a266e15abbe9b5"
     "dbf04e98b01ae3fdce786ae082a2bb"},
    {"012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678", "salt", 3, 65,
     "3d56cfa7330c2407086be758effb75111d2d65e33372645943465b927511731002137a44efc3a3c73c6fd667668b7777"
     "3f5dfd76bb962b7b1e5320383a0f96ee44"},
    {"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", "0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", 7, 200,
     "e2617d5ad828668d3cef7ce9b7066a18ba17667efc842240a74706268378b9212df8994a10125ec1e49e5eb425c2d4b3"
     "afa9fa2b988cd494051c42bd9ba76a3dee29d6fe0fdf1f7eb97e77a9f756f2214f75f466776fa8c25f50bdfe96f501dd"
     "9bef968c1508d0593cdee4744120ab46d3a68c16e673fc65823a7b88c29381686918ccd0c1332d3e6d3d99180f89eac2"
     "b4ec9925376bed8ead8733deb02ed3d7a86e8212baf521d27eb0fd067b517bd120c3ec4e671fd24097d6dbffebbe6148"
     "6241d5b6465d30f3"}};

/* The first three are from RFC 7914. The fourth one there needs 1 GB of memory. The others are from OpenSSL */
static const struct scrypt_vector scrypt_vectors[] = {
    {"", "", 16, 1, 1, 64,
     "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17"
     "e8d3e0fb2e0d3628cf35e20c38d18906"},
    {"password", "NaCl", 1024, 8, 16, 64,
     "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830da"
     "c727afb94a83ee6d8360cbdfa2cc0640"},
    {"pleaseletmein", "SodiumChloride", 16384, 8, 1, 64,
     "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9"
     "e61e85dc0d651e40dfcf017b45575887"},
    {"p", "s", 2, 1, 1, 1,
     "48"},
    {"password", "salt", 32768, 1, 1, 32,
     "c1516997788c1cff5d1020d784d9a31b4cd742ce4fcd4370288548fb0c5a96ea"},
    {"password", "salt", 64, 3, 2, 33,
     "b522eb55a72887a9950bc94efe05dc83a370b3e346ca6de28f4c4425441a280c40"},
    {"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", "0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", 128, 5, 3, 100,
     "b6c1dabb01fa5c79c5f3b804f90ddc2069a8f893a9b5d23bbef62736c9e7cc890955e0a219e2b5ba44c9f8ab46fab8eb"
     "20109fb70c7f732abe79366c4d806ab593a44d1f401f10b83cdce5ce3b6ad4bb8755d371bf97124627840e3eb1aba5db"
     "2de1e50e"}};

typedef bool (*pbkdf2_function)(const uint8_t* password, size_t password_len, const uint8_t* salt, size_t salt_len, uint32_t iterations, uint8_t* out, size_t out_len);

static void check_pbkdf2(pbkdf2_function pbkdf2, const struct pbkdf2_vector* vectors, size_t count)
{
    uint8_t out[MAX_LEN + 1];
    for (size_t i = 0; i < count; i++) {
        const struct pbkdf2_vector* v = &vectors[i];
        memset(out, 0xaa, sizeof(out));
        u_assert_int_eq(pbkdf2((const uint8_t*)v->password, strlen(v->password), (const uint8_t*)v->salt, strlen(v->salt), v->iterations, out, v->len), true);
        u_assert_str_eq(u_uint8_to_hex(out, v->len), v->result);
        u_assert_int_eq(out[v->len], 0xaa);
    }

    /* without a password and a salt */
    memset(out, 0xaa, sizeof(out));
    u_assert_int_eq(pbkdf2(NULL, 0, NULL, 0, 1, out, 1), true);
    u_assert_str_eq(u_uint8_to_hex(out, 1), vectors[2].result);
    u_assert_int_eq(pbkdf2(NULL, 0, NULL, 0, 1, out, 0), true);

    const uint8_t text[1] = {'a'};
    out[0] = 0xaa;
    u_assert_int_eq(pbkdf2(text, 1, text, 1, 0, out, 1), false);
    u_assert_int_eq(pbkdf2(NULL, 1, text, 1, 1, out, 1), false);
    u_assert_int_eq(pbkdf2(text, 1, NULL, 1, 1, out, 1), false);
    u_assert_int_eq(pbkdf2(text, 1, text, 1, 1, NULL, 1), false);
#if SIZE_MAX > UINT32_MAX
    u_assert_int_eq(pbkdf2(text, 1, text, 1, 1, out, (size_t)0xffffffff * 64 + 1), false);
#endif
    u_assert_int_eq(out[0], 0xaa);
}

void test_pbkdf2(void)
{
    check_pbkdf2(btc_pbkdf2_hmac_sha256, pbkdf2_sha256_vectors, ARRAYLEN(pbkdf2_sha256_vectors));
    check_pbkdf2(btc_pbkdf2_hmac_sha512, pbkdf2_sha512_vectors, ARRAYLEN(pbkdf2_sha512_vectors));
}

void test_scrypt(void)
{
    uint8_t out[MAX_LEN + 1];
    for (size_t i = 0; i < ARRAYLEN(scrypt_vectors); i++) {
        const struct scrypt_vector* v = &scrypt_vectors[i];
        memset(out, 0xaa, sizeof(out));
        alloc_count_start();
        const bool ok = btc_scrypt((const uint8_t*)v->password, strlen(v->password), (const uint8_t*)v->salt, strlen(v->salt), v->n, v->r, v->p, out, v->len);
        alloc_count_stop();
        u_assert_int_eq(ok, true);
        u_assert_int_eq((int)alloc_count_in_use(), 0);
        u_assert_str_eq(u_uint8_to_hex(out, v->len), v->result);
        u_assert_int_eq(out[v->len], 0xaa);
    }
    u_assert_int_eq(btc_scrypt(NULL, 0, NULL, 0, 16, 1, 1, out, 64), true);
    u_assert_str_eq(u_uint8_to_hex(out, 64), scrypt_vectors[0].result);
}

/* a mapper with a limited number of allocations */
static int allocations_left;

static void* malloc_limited(size_t size)
{
    return allocations_left-- > 0 ? malloc(size) : NULL;
}

static void* calloc_null(size_t count, size_t size)
{
    (void)count;
    (void)size;
    return NULL;
}

static void* realloc_null(void* ptr, size_t size)
{
    (void)ptr;
    (void)size;
    return NULL;
}

void test_scrypt_arguments(void)
{
    static const struct {
        uint64_t n;
        uint32_t r;
        uint32_t p;
    } invalid[] = {
        /* n isn't a power of 2, or 1 */
        {0, 8, 1},
        {1, 8, 1},
        {3, 8, 1},
        {1023, 8, 1},
        {((uint64_t)1 << 63) + 1, 8, 1},
        /* n has to be below 2^(16 * r) */
        {(uint64_t)1 << 16, 1, 1},
        {(uint64_t)1 << 32, 2, 1},
        {(uint64_t)1 << 48, 3, 1},
        {16, 0, 1},
        {16, 8, 0},
        /* r * p has to be below 2^30 */
        {2, 1 << 15, 1 << 15},
        {2, 1 << 30, 1},
        {2, UINT32_MAX, UINT32_MAX},
        /* more memory than a computer can address */
        {(uint64_t)1 << 63, 8, 1},
        {(uint64_t)1 << 54, 8, 1},
        {(uint64_t)1 << 28, (1 << 30) - 1, 1}};
    const uint8_t text[1] = {'a'};
    uint8_t out[1] = {0xaa};
    for (size_t i = 0; i < ARRAYLEN(invalid); i++)
        u_assert_int_eq(btc_scrypt(text, 1, text, 1, invalid[i].n, invalid[i].r, invalid[i].p, out, 1), false);
#if SIZE_MAX == UINT32_MAX
    u_assert_int_eq(btc_scrypt(text, 1, text, 1, 2, (1 << 24) + 1, 1, out, 1), false);
    u_assert_int_eq(btc_scrypt(text, 1, text, 1, 1 << 22, 8, 1, out, 1), false);
#endif
    u_assert_int_eq(btc_scrypt(NULL, 1, text, 1, 16, 8, 1, out, 1), false);
    u_assert_int_eq(btc_scrypt(text, 1, NULL, 1, 16, 8, 1, out, 1), false);
    u_assert_int_eq(btc_scrypt(text, 1, text, 1, 16, 8, 1, NULL, 1), false);
#if SIZE_MAX > UINT32_MAX
    u_assert_int_eq(btc_scrypt(text, 1, text, 1, 16, 8, 1, out, (size_t)0xffffffff * 32 + 1), false);
#endif

    /* no memory, or only a part of it */
    const btc_mem_mapper mapper = {malloc_limited, calloc_null, realloc_null, free};
    for (int i = 0; i < 2; i++) {
        allocations_left = i;
        btc_mem_set_mapper(mapper);
        const bool ok = btc_scrypt(text, 1, text, 1, 16, 8, 1, out, 1);
        btc_mem_set_mapper_default();
        u_assert_int_eq(ok, false);
        u_assert_int_eq(out[0], 0xaa);
    }
}
