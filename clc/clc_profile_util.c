/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_profile_util.c — small shared helpers for the CLC profile modules.
 */

#include "clc_profile_internal.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int clc_reason_set(char *reason, size_t rn, const char *code) {
    if (reason != NULL && rn > 0) {
        snprintf(reason, rn, "%s", code != NULL ? code : "");
    }
    return -1;
}

int clc_reason_set_detail(char *reason, size_t rn, const char *code,
                          const char *detail) {
    if (reason != NULL && rn > 0) {
        if (detail != NULL && *detail != '\0') {
            snprintf(reason, rn, "%s: %s", code, detail);
        } else {
            snprintf(reason, rn, "%s", code);
        }
    }
    return -1;
}

int clc_split_colon(const char *s, char ***out) {
    size_t n = 1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p == ':') {
            n++;
        }
    }
    char **parts = calloc(n, sizeof(char *));
    if (parts == NULL) {
        return -1;
    }
    size_t idx = 0;
    const char *start = s;
    for (const char *p = s;; p++) {
        if (*p == ':' || *p == '\0') {
            size_t len = (size_t)(p - start);
            char *part = malloc(len + 1);
            if (part == NULL) {
                clc_split_free(parts, (int)idx);
                return -1;
            }
            memcpy(part, start, len);
            part[len] = '\0';
            parts[idx++] = part;
            if (*p == '\0') {
                break;
            }
            start = p + 1;
        }
    }
    *out = parts;
    return (int)n;
}

void clc_split_free(char **parts, int n) {
    if (parts == NULL) {
        return;
    }
    for (int i = 0; i < n; i++) {
        free(parts[i]);
    }
    free(parts);
}

int clc_strict_int(const char *s, long long *out) {
    if (s == NULL || *s == '\0') {
        return -1;
    }
    const char *p = s;
    int neg = 0;
    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        p++;
    }
    if (*p == '\0') {
        return -1;
    }
    unsigned long long acc = 0;
    const unsigned long long limit =
        neg ? (unsigned long long)INT64_MAX + 1ULL
            : (unsigned long long)INT64_MAX;
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        unsigned d = (unsigned)(*p - '0');
        if (acc > (limit - d) / 10ULL) {
            return -1; /* overflow, like strconv.Atoi */
        }
        acc = acc * 10ULL + d;
    }
    if (neg) {
        *out = (acc == (unsigned long long)INT64_MAX + 1ULL)
                   ? INT64_MIN
                   : -(long long)acc;
    } else {
        *out = (long long)acc;
    }
    return 0;
}

int clc_json_has_duplicate_keys(const cJSON *v) {
    if (v == NULL) {
        return 0;
    }
    if (cJSON_IsArray(v)) {
        for (const cJSON *it = v->child; it != NULL; it = it->next) {
            if (clc_json_has_duplicate_keys(it)) {
                return 1;
            }
        }
        return 0;
    }
    if (!cJSON_IsObject(v)) {
        return 0;
    }
    for (const cJSON *a = v->child; a != NULL; a = a->next) {
        for (const cJSON *b = a->next; b != NULL; b = b->next) {
            if (a->string != NULL && b->string != NULL &&
                strcmp(a->string, b->string) == 0) {
                return 1;
            }
        }
        if (clc_json_has_duplicate_keys(a)) {
            return 1;
        }
    }
    return 0;
}

int clc_json_key_present(const cJSON *obj, const char *key) {
    if (obj == NULL || key == NULL || !cJSON_IsObject(obj)) {
        return 0;
    }
    for (const cJSON *it = obj->child; it != NULL; it = it->next) {
        if (it->string != NULL && strcmp(it->string, key) == 0) {
            return 1;
        }
    }
    return 0;
}

static const char b64url_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int clc_b64url_encode(const unsigned char *p, size_t n, char **out) {
    size_t olen = (n / 3) * 4 + ((n % 3) == 1 ? 2 : (n % 3) == 2 ? 3 : 0);
    char *buf = malloc(olen + 1);
    if (buf == NULL) {
        return -1;
    }
    size_t i = 0, j = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8) |
                     (uint32_t)p[i + 2];
        buf[j++] = b64url_alphabet[(v >> 18) & 63];
        buf[j++] = b64url_alphabet[(v >> 12) & 63];
        buf[j++] = b64url_alphabet[(v >> 6) & 63];
        buf[j++] = b64url_alphabet[v & 63];
        i += 3;
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)p[i] << 16;
        buf[j++] = b64url_alphabet[(v >> 18) & 63];
        buf[j++] = b64url_alphabet[(v >> 12) & 63];
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8);
        buf[j++] = b64url_alphabet[(v >> 18) & 63];
        buf[j++] = b64url_alphabet[(v >> 12) & 63];
        buf[j++] = b64url_alphabet[(v >> 6) & 63];
    }
    buf[j] = '\0';
    *out = buf;
    return 0;
}

static int b64url_value(char c) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return 26 + (c - 'a');
    }
    if (c >= '0' && c <= '9') {
        return 52 + (c - '0');
    }
    if (c == '-') {
        return 62;
    }
    if (c == '_') {
        return 63;
    }
    return -1;
}

int clc_b64url_decode(const char *s, unsigned char **out, size_t *outlen) {
    if (s == NULL) {
        return -1;
    }
    size_t n = strlen(s);
    /* RawURLEncoding: no padding, and len % 4 == 1 is impossible. */
    if (n % 4 == 1) {
        return -1;
    }
    size_t olen = (n / 4) * 3;
    if (n % 4 == 2) {
        olen += 1;
    } else if (n % 4 == 3) {
        olen += 2;
    }
    unsigned char *buf = malloc(olen ? olen : 1);
    if (buf == NULL) {
        return -1;
    }
    size_t i = 0, j = 0;
    while (i + 4 <= n) {
        int a = b64url_value(s[i]), b = b64url_value(s[i + 1]);
        int c = b64url_value(s[i + 2]), d = b64url_value(s[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) {
            free(buf);
            return -1;
        }
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)c << 6) | (uint32_t)d;
        buf[j++] = (unsigned char)(v >> 16);
        buf[j++] = (unsigned char)(v >> 8);
        buf[j++] = (unsigned char)v;
        i += 4;
    }
    if (n - i == 2) {
        int a = b64url_value(s[i]), b = b64url_value(s[i + 1]);
        if (a < 0 || b < 0) {
            free(buf);
            return -1;
        }
        buf[j++] = (unsigned char)(((uint32_t)a << 2) | ((uint32_t)b >> 4));
    } else if (n - i == 3) {
        int a = b64url_value(s[i]), b = b64url_value(s[i + 1]);
        int c = b64url_value(s[i + 2]);
        if (a < 0 || b < 0 || c < 0) {
            free(buf);
            return -1;
        }
        uint32_t v = ((uint32_t)a << 10) | ((uint32_t)b << 4) |
                     ((uint32_t)c >> 2);
        buf[j++] = (unsigned char)(v >> 8);
        buf[j++] = (unsigned char)v;
    }
    *out = buf;
    if (outlen != NULL) {
        *outlen = j;
    }
    return 0;
}
