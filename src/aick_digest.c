/* SPDX-License-Identifier: Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

/* SHA-256 (FIPS 180-4), lowercase hex, and standard base64 — see
 * aick_digest.h. */

#include "aick_digest.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ── SHA-256 ──────────────────────────────────────────────────────────── */

typedef struct {
    uint32_t h[8];
    uint64_t nbits;
    unsigned char block[64];
    size_t blocklen;
} sha256_ctx;

static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_transform(sha256_ctx *c, const unsigned char *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR32(w[i - 15], 7) ^ ROTR32(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = ROTR32(w[i - 2], 17) ^ ROTR32(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(sha256_ctx *c) {
    c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85;
    c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
    c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c;
    c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
    c->nbits = 0;
    c->blocklen = 0;
}

static void sha256_update(sha256_ctx *c, const unsigned char *p, size_t n) {
    c->nbits += (uint64_t)n * 8;
    while (n > 0) {
        size_t take = 64 - c->blocklen;
        if (take > n) {
            take = n;
        }
        memcpy(c->block + c->blocklen, p, take);
        c->blocklen += take;
        p += take;
        n -= take;
        if (c->blocklen == 64) {
            sha256_transform(c, c->block);
            c->blocklen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, unsigned char out[32]) {
    uint64_t bits = c->nbits;
    unsigned char pad = 0x80;
    sha256_update(c, &pad, 1);
    unsigned char zero = 0x00;
    while (c->blocklen != 56) {
        sha256_update(c, &zero, 1);
    }
    unsigned char len[8];
    for (int i = 0; i < 8; i++) {
        len[i] = (unsigned char)(bits >> (56 - 8 * i));
    }
    sha256_update(c, len, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(c->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(c->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(c->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)(c->h[i]);
    }
}

void aick_sha256(const unsigned char *p, size_t n, unsigned char out[32]) {
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, p, n);
    sha256_final(&c, out);
}

void aick_hex_encode(const unsigned char *p, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = hex[p[i] >> 4];
        out[i * 2 + 1] = hex[p[i] & 0x0f];
    }
    out[n * 2] = '\0';
}

/* ── standard base64 ──────────────────────────────────────────────────── */

static const char b64std_alpha[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64std_lut(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}

int aick_b64std_decode(const char *s, size_t n, unsigned char **out,
                       size_t *olen) {
    *out = NULL;
    *olen = 0;
    if (s == NULL)
        return -1;
    if (n > (SIZE_MAX - 3) / 3 * 4)
        return -1; /* overflow in allocation below */
    unsigned char *buf = malloc(((n + 3) / 4) * 3 + 1);
    if (buf == NULL) {
        return -1;
    }
    size_t w = 0, data_chars = 0, pad = 0;
    int seen_pad = 0;
    uint32_t acc = 0;
    size_t bits = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '\n' || ch == '\r') {
            continue;
        }
        if (ch == '=') {
            seen_pad = 1;
            pad++;
            continue;
        }
        if (seen_pad) {
            free(buf);
            return -1; /* data after padding */
        }
        int v = b64std_lut(ch);
        if (v < 0) {
            free(buf);
            return -1;
        }
        data_chars++;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            buf[w++] = (unsigned char)((acc >> bits) & 0xff);
        }
    }
    if (pad > 2 || (data_chars + pad) % 4 != 0 ||
        (pad == 0 && data_chars % 4 == 1) ||
        (pad == 1 && data_chars % 4 != 3) ||
        (pad == 2 && data_chars % 4 != 2) ||
        (bits > 0 && (acc & ((1u << bits) - 1)) != 0)) {
        free(buf);
        return -1;
    }
    buf[w] = '\0';
    *out = buf;
    *olen = w;
    return 0;
}

int aick_b64std_encode(const unsigned char *p, size_t n, char **out) {
    *out = NULL;
    size_t olen = ((n + 2) / 3) * 4;
    char *buf = malloc(olen + 1);
    if (buf == NULL) {
        return -1;
    }
    size_t w = 0;
    for (size_t i = 0; i < n; i += 3) {
        size_t rem = n - i;
        uint32_t v = (uint32_t)p[i] << 16;
        if (rem > 1) {
            v |= (uint32_t)p[i + 1] << 8;
        }
        if (rem > 2) {
            v |= (uint32_t)p[i + 2];
        }
        buf[w++] = b64std_alpha[(v >> 18) & 0x3f];
        buf[w++] = b64std_alpha[(v >> 12) & 0x3f];
        buf[w++] = rem > 1 ? b64std_alpha[(v >> 6) & 0x3f] : '=';
        buf[w++] = rem > 2 ? b64std_alpha[v & 0x3f] : '=';
    }
    buf[w] = '\0';
    *out = buf;
    return 0;
}
