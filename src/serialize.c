/* Copyright 2012 exMULTI, Inc.
 * Distributed under the MIT/X11 software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 */

#include <btc/serialize.h>
#include <btc/cstr.h>

#include <string.h>

#include "crypto_common.h"
#include "serialize_internal.h"

void ser_bytes(cstring* s, const void* p, size_t len)
{
    cstr_append_buf(s, p, len);
}

void ser_u16(cstring* s, uint16_t v_)
{
    unsigned char v[sizeof(v_)];
    write_le16(v, v_);
    cstr_append_buf(s, v, sizeof(v));
}

void ser_u32(cstring* s, uint32_t v_)
{
    unsigned char v[sizeof(v_)];
    write_le32(v, v_);
    cstr_append_buf(s, v, sizeof(v));
}

void ser_s32(cstring* s, int32_t v_)
{
    ser_u32(s, (uint32_t)v_);
}

void ser_u64(cstring* s, uint64_t v_)
{
    unsigned char v[sizeof(v_)];
    write_le64(v, v_);
    cstr_append_buf(s, v, sizeof(v));
}

void ser_s64(cstring* s, int64_t v_)
{
    ser_u64(s, (uint64_t)v_);
}

void ser_u256(cstring* s, const unsigned char* v_)
{
    ser_bytes(s, v_, 32);
}

void ser_varlen(cstring* s, uint64_t vlen)
{
    unsigned char c;

    if (vlen < 253) {
        c = (unsigned char)vlen;
        ser_bytes(s, &c, 1);
    }

    else if (vlen < 0x10000) {
        c = 253;
        ser_bytes(s, &c, 1);
        ser_u16(s, (uint16_t)vlen);
    }

    else if (vlen <= UINT32_MAX) {
        c = 254;
        ser_bytes(s, &c, 1);
        ser_u32(s, (uint32_t)vlen);
    }

    else {
        c = 255;
        ser_bytes(s, &c, 1);
        ser_u64(s, vlen);
    }
}

void ser_str(cstring* s, const char* s_in, size_t maxlen)
{
    size_t slen = 0;
    while (slen < maxlen && s_in[slen])
        slen++;

    ser_varlen(s, slen);
    ser_bytes(s, s_in, slen);
}

void ser_varstr(cstring* s, const cstring* s_in)
{
    if (!s_in || !s_in->len) {
        ser_varlen(s, 0);
        return;
    }

    ser_varlen(s, s_in->len);
    ser_bytes(s, s_in->str, s_in->len);
}

void btc_sha256_update_le(btc_sha256_ctx* ctx, uint64_t value, size_t len)
{
    uint8_t bytes[sizeof(value)];
    for (size_t i = 0; i < len; i++)
        bytes[i] = (uint8_t)(value >> (8 * i));
    btc_sha256_update(ctx, bytes, len);
}

void btc_sha256_update_varlen(btc_sha256_ctx* ctx, uint64_t vlen)
{
    const size_t size = vlen < 253 ? 1 : (vlen < 0x10000 ? 2 : (vlen <= UINT32_MAX ? 4 : 8));
    if (size > 1)
        btc_sha256_update_le(ctx, size == 2 ? 253 : (size == 4 ? 254 : 255), 1);
    btc_sha256_update_le(ctx, vlen, size);
}

void btc_sha256_update_varstr(btc_sha256_ctx* ctx, const cstring* s)
{
    const size_t len = s ? s->len : 0;
    btc_sha256_update_varlen(ctx, len);
    if (len)
        btc_sha256_update(ctx, (const uint8_t*)s->str, len);
}

int deser_skip(struct const_buffer* buf, size_t len)
{
    char* p;
    if (buf->len < len)
        return false;

    p = (char*)buf->p;
    p += len;
    buf->p = p;
    buf->len -= len;

    return true;
}

int deser_bytes(void* po, struct const_buffer* buf, size_t len)
{
    char* p;
    if (buf->len < len)
        return false;
    if (len == 0)
        return true;

    memcpy(po, buf->p, len);
    p = (char*)buf->p;
    p += len;
    buf->p = p;
    buf->len -= len;

    return true;
}

int deser_u16(uint16_t* vo, struct const_buffer* buf)
{
    unsigned char v[sizeof(*vo)];

    if (!deser_bytes(v, buf, sizeof(v)))
        return false;

    *vo = read_le16(v);
    return true;
}

int deser_s32(int32_t* vo, struct const_buffer* buf)
{
    unsigned char v[sizeof(*vo)];

    if (!deser_bytes(v, buf, sizeof(v)))
        return false;

    *vo = (int32_t)read_le32(v);
    return true;
}

int deser_u32(uint32_t* vo, struct const_buffer* buf)
{
    unsigned char v[sizeof(*vo)];

    if (!deser_bytes(v, buf, sizeof(v)))
        return false;

    *vo = read_le32(v);
    return true;
}

int deser_u64(uint64_t* vo, struct const_buffer* buf)
{
    unsigned char v[sizeof(*vo)];

    if (!deser_bytes(v, buf, sizeof(v)))
        return false;

    *vo = read_le64(v);
    return true;
}

int deser_u256(uint256 vo, struct const_buffer* buf)
{
    return deser_bytes(vo, buf, 32);
}

/* Only the shortest encoding of a value is valid, and values that are too large are
   rejected instead of truncated */
int deser_varlen(uint32_t* lo, struct const_buffer* buf)
{
    unsigned char c;
    uint32_t len;

    /* callers that ignore the result must not work with an uninitialized count */
    *lo = 0;

    if (!deser_bytes(&c, buf, 1))
        return false;
    if (c < 253) {
        len = c;
    } else if (c == 253) {
        uint16_t v16;
        if (!deser_u16(&v16, buf) || v16 < 253)
            return false;
        len = v16;
    } else if (c == 254) {
        if (!deser_u32(&len, buf) || len < 0x10000)
            return false;
    } else {
        /* a value that needs 8 bytes is always larger than BTC_MAX_SERIALIZED_SIZE */
        return false;
    }
    if (len > BTC_MAX_SERIALIZED_SIZE)
        return false;

    *lo = len;
    return true;
}

int deser_str(char* so, struct const_buffer* buf, size_t maxlen)
{
    uint32_t len;
    size_t copy_len;
    if (maxlen == 0)
        return false;
    if (!deser_varlen(&len, buf))
        return false;

    /* if input larger than buffer, truncate copy, skip remainder */
    /* always keep one byte for the C string null */
    copy_len = len;
    if (copy_len > maxlen - 1)
        copy_len = maxlen - 1;

    if (!deser_bytes(so, buf, copy_len))
        return false;
    so[copy_len] = 0;

    return deser_skip(buf, len - copy_len);
}

int deser_varstr(cstring** so, struct const_buffer* buf)
{
    uint32_t len;
    cstring* s;
    char* p;

    if (*so) {
        cstr_free(*so, 1);
        *so = NULL;
    }

    if (!deser_varlen(&len, buf))
        return false;

    if (buf->len < len)
        return false;

    s = cstr_new_buf(buf->p, len);
    if (!s)
        return false;

    p = (char*)buf->p;
    p += len;
    buf->p = p;
    buf->len -= len;

    *so = s;

    return true;
}

int deser_s64(int64_t* vo, struct const_buffer* buf)
{
    return deser_u64((uint64_t*)vo, buf);
}
