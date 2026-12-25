/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * jcs.c — RFC 8785 (JSON Canonicalization Scheme) canonical serialization,
 * operating over cJSON trees.
 *
 * This is the byte substrate for the CLC-v1 identity/digest/size paths: the
 * canonical digest (jcs-sha256) and the §6.2 params size cap both measure a
 * value's JCS encoding.  Go's encoding/json is not JCS (it HTML-escapes
 * &<> and orders map keys by UTF-8 bytes), so this module is a faithful port
 * of register/semantics/canonical.go:
 *
 *   - object members ordered by UTF-16 code units (§3.2.3);
 *   - strings escaped only as §3.2.2.2 requires (`"` `\` and control chars,
 *     multi-byte sequences passed through verbatim);
 *   - numbers rendered per ECMAScript Number::toString (§3.2.2.3) — shortest
 *     round-tripping digits, integers without fraction/exponent, -0 as 0;
 *   - invalid UTF-8 and lone surrogates refuse, never silently U+FFFD'd.
 *
 * The caller provides cJSON trees which are already decoded; string validity is
 * re-checked here so a malformed byte sequence can never leak into a digest.
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <locale.h>

#include <cJSON.h>

#include "clc.h"
#include "jcs-priv.h"

/* ── growable buffer ──────────────────────────────────────────────────── */

void jcs_buf_init(jcs_buf *b) {
    b->p = NULL;
    b->len = b->cap = 0;
    b->oom = 0;
}

void jcs_buf_free(jcs_buf *b) {
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
    b->oom = 0;
}

int jcs_buf_reserve(jcs_buf *b, size_t extra) {
    /* Overflow-safe: a wrapped size would under-allocate and overflow in
     * the caller's memcpy. */
    if (extra > (size_t)-1 - b->len - 1) {
        b->oom = 1;
        return -1;
    }
    size_t need = b->len + extra + 1;
    if (need <= b->cap) {
        return 0;
    }
    size_t ncap = b->cap ? b->cap : 64;
    while (ncap < need) {
        if (ncap > (size_t)-1 / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    char *np = realloc(b->p, ncap);
    if (np == NULL) {
        b->oom = 1;
        return -1;
    }
    b->p = np;
    b->cap = ncap;
    return 0;
}

void jcs_buf_append(jcs_buf *b, const char *s, size_t n) {
    if (jcs_buf_reserve(b, n) != 0) {
        return; /* jcs_buf.oom is set; callers that care check it */
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
}

void jcs_buf_appendc(jcs_buf *b, char c) {
    if (jcs_buf_reserve(b, 1) != 0) {
        return;
    }
    b->p[b->len++] = c;
}

/* ── UTF-8 / surrogate handling ───────────────────────────────────────── */

/* jcs_valid_utf8: standard UTF-8 validity, but the three-byte form of a lone
 * surrogate (ED A0..BF 80..BF) is invalid — mirroring checkCanonicalString. */
int jcs_valid_utf8(const char *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) {
            i += 1;
            continue;
        }
        int len;
        unsigned long cp;
        if (c >= 0xC2 && c <= 0xDF) {
            len = 2;
            cp = c & 0x1F;
        } else if (c >= 0xE0 && c <= 0xEF) {
            len = 3;
            cp = c & 0x0F;
        } else if (c >= 0xF0 && c <= 0xF4) {
            len = 4;
            cp = c & 0x07;
        } else {
            return 0;
        }
        if (i + len > n) {
            return 0;
        }
        for (int j = 1; j < len; j++) {
            unsigned char cc = (unsigned char)s[i + j];
            if ((cc & 0xC0) != 0x80) {
                return 0;
            }
            cp = (cp << 6) | (cc & 0x3F);
        }
        /* structural constraints */
        if (len == 3) {
            if (c == 0xE0 && (unsigned char)s[i + 1] < 0xA0)
                return 0; /* overlong */
            if (c == 0xED && (unsigned char)s[i + 1] > 0x9F)
                return 0; /* surrogate */
        }
        if (len == 4) {
            if (c == 0xF0 && (unsigned char)s[i + 1] < 0x90)
                return 0; /* overlong */
            if (c == 0xF4 && (unsigned char)s[i + 1] > 0x8F)
                return 0; /* > U+10FFFF */
        }
        if (cp > 0x10FFFF) {
            return 0;
        }
        i += len;
    }
    return 1;
}

/* ── canonical string writer (RFC 8785 §3.2.2.2) ──────────────────────── */

int jcs_write_canonical_string(jcs_buf *b, const char *s, size_t n) {
    if (!jcs_valid_utf8(s, n)) {
        return -1;
    }
    static const char hex[] = "0123456789abcdef";
    jcs_buf_appendc(b, '"');
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':
            jcs_buf_append(b, "\\\"", 2);
            break;
        case '\\':
            jcs_buf_append(b, "\\\\", 2);
            break;
        case '\b':
            jcs_buf_append(b, "\\b", 2);
            break;
        case '\f':
            jcs_buf_append(b, "\\f", 2);
            break;
        case '\n':
            jcs_buf_append(b, "\\n", 2);
            break;
        case '\r':
            jcs_buf_append(b, "\\r", 2);
            break;
        case '\t':
            jcs_buf_append(b, "\\t", 2);
            break;
        default:
            if (c < 0x20) {
                char esc[6] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 0x0F]};
                jcs_buf_append(b, esc, 6);
            } else {
                jcs_buf_appendc(b, (char)c);
            }
            break;
        }
    }
    jcs_buf_appendc(b, '"');
    return 0;
}

/* ── ECMAScript Number::toString (RFC 8785 §3.2.2.3) ──────────────────── */

/* printf/strtod honour LC_NUMERIC, but RFC 8785 always uses '.'.  Normalize
 * the locale's decimal separator to '.' (and back for the round-trip
 * strtod), so the canonical form does not depend on the process locale. */
static void decimal_point_to_dot(char *buf, size_t cap) {
    const char *dp = localeconv()->decimal_point;
    size_t dl = dp != NULL ? strlen(dp) : 0;
    if (dl == 0 || (dl == 1 && dp[0] == '.')) {
        return;
    }
    char *p = strstr(buf, dp);
    if (p == NULL) {
        return;
    }
    size_t rest = strlen(p + dl);
    if ((size_t)(p - buf) + 1 + rest + 1 > cap) {
        return;
    }
    *p = '.';
    memmove(p + 1, p + dl, rest + 1);
}

/* Copy buf ('.' separator) restoring the locale's separator for strtod.
 * Returns out, or NULL when out cannot hold the result. */
static char *dot_to_decimal_point(const char *buf, char *out, size_t cap) {
    const char *dp = localeconv()->decimal_point;
    size_t dl = dp != NULL ? strlen(dp) : 1;
    if (dp == NULL) {
        dp = ".";
    }
    const char *dot = strchr(buf, '.');
    if (dot == NULL) {
        snprintf(out, cap, "%s", buf);
        return out;
    }
    size_t pre = (size_t)(dot - buf);
    size_t rest = strlen(dot + 1);
    if (pre + dl + rest + 1 > cap) {
        return NULL;
    }
    memcpy(out, buf, pre);
    memcpy(out + pre, dp, dl);
    memcpy(out + pre + dl, dot + 1, rest + 1);
    return out;
}

/* shortest_e writes the shortest round-tripping scientific form of absv as
 * "d.dddde±XX" (like Go's strconv.FormatFloat(f,'e',-1,64)), returning the
 * digits without the dot, the exponent, and the pre-dot/frac layout. */
static int shortest_e(double v, char *digits, size_t dcap, int *exp10,
                      int *frac_len) {
    char buf[48];
    /* Precision p = number of significant digits; "%.*e" takes digits after
     * the point, so pass p-1.  First p that round-trips is the shortest. */
    for (int p = 1; p <= 17; p++) {
        int n = snprintf(buf, sizeof buf, "%.*e", p - 1, v);
        if (n < 0) {
            return -1;
        }
        decimal_point_to_dot(buf, sizeof buf);
        char roundtrip[48];
        if (dot_to_decimal_point(buf, roundtrip, sizeof roundtrip) == NULL ||
            strtod(roundtrip, NULL) != v) {
            continue;
        }
        /* parse "d.dddd……e±XX" */
        char *e = strchr(buf, 'e');
        if (e == NULL) {
            return -1;
        }
        *exp10 = (int)strtol(e + 1, NULL, 10);
        size_t mant_len = (size_t)(e - buf);
        int dot_off = -1;
        size_t dlen = 0;
        for (size_t i = 0; i < mant_len; i++) {
            char c = buf[i];
            if (c == '.') {
                dot_off = (int)i;
                continue;
            }
            if (dlen + 1 < dcap) {
                digits[dlen++] = c;
            }
        }
        *frac_len = 0;
        if (dot_off >= 0) {
            *frac_len = (int)mant_len - dot_off - 1;
        }
        digits[dlen] = '\0';
        return (int)dlen;
    }
    return -1;
}

int jcs_format_float(double f, char *out, size_t cap) {
    if (isnan(f) || isinf(f)) {
        return -1;
    }
    int pos = 0;
    if (f == 0) { /* covers +0 and -0 */
        if (cap > 1) {
            out[0] = '0';
            out[1] = '\0';
        }
        return 1;
    }
    int neg = signbit(f);
    char digits[24];
    int exp10, frac_len;
    if (shortest_e(fabs(f), digits, sizeof digits, &exp10, &frac_len) < 0) {
        return -1;
    }
    /* trim trailing zeros */
    size_t k = strlen(digits);
    while (k > 0 && digits[k - 1] == '0') {
        k--;
    }
    if (k == 0) {
        digits[0] = '0';
        k = 1;
    }
    int n = (int)k + exp10 - frac_len;

    if (neg) {
        if ((size_t)pos + 1 < cap) {
            out[pos++] = '-';
        }
    }
    if (n >= 0 && (size_t)n >= k && n <= 21) {
        for (size_t i = 0; i < k; i++) {
            if ((size_t)pos + 1 < cap) {
                out[pos++] = digits[i];
            }
        }
        for (int i = 0; i < n - (int)k; i++) {
            if ((size_t)pos + 1 < cap) {
                out[pos++] = '0';
            }
        }
    } else if (n > 0 && n <= 21) {
        for (int i = 0; i < n; i++) {
            if ((size_t)pos + 1 < cap) {
                out[pos++] = digits[i];
            }
        }
        if ((size_t)pos + 1 < cap) {
            out[pos++] = '.';
        }
        for (size_t i = (size_t)n; i < k; i++) {
            if ((size_t)pos + 1 < cap) {
                out[pos++] = digits[i];
            }
        }
    } else if (n > -6 && n <= 0) {
        if ((size_t)pos + 2 < cap) {
            out[pos++] = '0';
            out[pos++] = '.';
        }
        for (int i = 0; i < -n; i++) {
            if ((size_t)pos + 1 < cap) {
                out[pos++] = '0';
            }
        }
        for (size_t i = 0; i < k; i++) {
            if ((size_t)pos + 1 < cap) {
                out[pos++] = digits[i];
            }
        }
    } else {
        if (k == 1) {
            if ((size_t)pos + 1 < cap) {
                out[pos++] = digits[0];
            }
        } else {
            if ((size_t)pos + 1 < cap) {
                out[pos++] = digits[0];
                out[pos++] = '.';
            }
            for (size_t i = 1; i < k; i++) {
                if ((size_t)pos + 1 < cap) {
                    out[pos++] = digits[i];
                }
            }
        }
        int e = n - 1;
        char esc[16];
        int en = snprintf(esc, sizeof esc, "e%c%d", e >= 0 ? '+' : '-', abs(e));
        for (int i = 0; i < en && (size_t)pos + 1 < cap; i++) {
            out[pos++] = esc[i];
        }
    }
    if ((size_t)pos < cap) {
        out[pos] = '\0';
    }
    return pos;
}

/* ── UTF-16 code-unit ordering (§3.2.3) ───────────────────────────────── */

/* push the UTF-16 code units of code point cp into u[], return count (1 or 2). */
static int utf16_units(unsigned long cp, unsigned short u[2]) {
    if (cp < 0x10000) {
        u[0] = (unsigned short)cp;
        return 1;
    }
    cp -= 0x10000;
    u[0] = (unsigned short)(0xD800 + (cp >> 10));
    u[1] = (unsigned short)(0xDC00 + (cp & 0x3FF));
    return 2;
}

/* next UTF-16 code unit for the UTF-8 byte sequence at *pp (advances past a
 * full code point's UTF-16 units: caller fills u[2], we return count).  Input
 * is normally pre-validated by jcs_valid_utf8; the end bound is still honoured
 * so a malformed sequence can never read past the string. */
static int next_utf16(const char **pp, const char *end, unsigned short u[2]) {
    const char *p = *pp;
    if (p >= end) {
        return 0;
    }
    unsigned char c = (unsigned char)*p++;
    unsigned long cp;
    int need;
    if (c < 0x80) {
        cp = c;
        need = 0;
    } else if (c < 0xE0) {
        cp = c & 0x1F;
        need = 1;
    } else if (c < 0xF0) {
        cp = c & 0x0F;
        need = 2;
    } else {
        cp = c & 0x07;
        need = 3;
    }
    for (int i = 0; i < need; i++) {
        if (p >= end) {
            *pp = p;
            return 0; /* truncated sequence: no code unit */
        }
        cp = (cp << 6) | ((unsigned char)*p++ & 0x3F);
    }
    int cnt = utf16_units(cp, u);
    *pp = p;
    return cnt;
}

int jcs_utf16_cmp(const char *a, size_t an, const char *b, size_t bn) {
    const char *ae = a + an, *be = b + bn;
    unsigned short ua[2], ub[2];
    while (a < ae && b < be) {
        int ca = next_utf16(&a, ae, ua);
        int cb = next_utf16(&b, be, ub);
        if (ca == 0 || cb == 0) {
            /* A malformed tail compares by remaining bytes (deterministic,
             * never reads out of bounds). */
            if (ca != cb) {
                return ca < cb ? -1 : 1;
            }
            break;
        }
        for (int i = 0; i < ca && i < cb; i++) {
            if (ua[i] != ub[i]) {
                return ua[i] < ub[i] ? -1 : 1;
            }
        }
        if (ca != cb) {
            return ca < cb ? -1 : 1;
        }
    }
    if (a < ae)
        return 1; /* a longer */
    if (b < be)
        return -1; /* b longer */
    return 0;
}

/* ── top-level canonical JSON over a cJSON tree ───────────────────────── */

static int jcs_write_value(jcs_buf *b, const cJSON *v);

typedef struct {
    const char *key;
    const cJSON *item;
} kv;

static int kv_cmp(const void *pa, const void *pb) {
    const kv *a = pa, *b = pb;
    return jcs_utf16_cmp(a->key, strlen(a->key), b->key, strlen(b->key));
}

static int jcs_write_object(jcs_buf *b, const cJSON *obj) {
    size_t nmemb = 0;
    for (const cJSON *c = obj->child; c; c = c->next) {
        const char *k = c->string ? c->string : "";
        /* Keys are sorted before they are written, so an invalid key must be
         * refused here: the UTF-16 comparator is only defined on valid UTF-8. */
        if (!jcs_valid_utf8(k, strlen(k))) {
            return -1;
        }
        nmemb++;
    }
    kv *arr = nmemb ? malloc(sizeof(kv) * nmemb) : NULL;
    if (nmemb && !arr) {
        return -1;
    }
    size_t i = 0;
    for (const cJSON *c = obj->child; c; c = c->next) {
        arr[i].key = c->string ? c->string : "";
        arr[i].item = c;
        i++;
    }
    if (nmemb > 1) {
        qsort(arr, nmemb, sizeof(kv), kv_cmp);
    }
    jcs_buf_appendc(b, '{');
    for (size_t j = 0; j < nmemb; j++) {
        if (j > 0) {
            jcs_buf_appendc(b, ',');
        }
        if (jcs_write_canonical_string(b, arr[j].key, strlen(arr[j].key)) != 0) {
            free(arr);
            return -1;
        }
        jcs_buf_appendc(b, ':');
        if (jcs_write_value(b, arr[j].item) != 0) {
            free(arr);
            return -1;
        }
    }
    jcs_buf_appendc(b, '}');
    free(arr);
    return 0;
}

static int jcs_write_value(jcs_buf *b, const cJSON *v) {
    if (!v) {
        jcs_buf_append(b, "null", 4);
        return 0;
    }
    switch (v->type & 0xFF) {
    case cJSON_NULL:
        jcs_buf_append(b, "null", 4);
        return 0;
    case cJSON_False:
        jcs_buf_append(b, "false", 5);
        return 0;
    case cJSON_True:
        jcs_buf_append(b, "true", 4);
        return 0;
    case cJSON_Number: {
        char buf[32];
        int n = jcs_format_float(v->valuedouble, buf, sizeof buf);
        if (n < 0) {
            return -1;
        }
        jcs_buf_append(b, buf, (size_t)n);
        return 0;
    }
    case cJSON_String:
        return jcs_write_canonical_string(b, v->valuestring,
                                          strlen(v->valuestring));
    case cJSON_Array:
        jcs_buf_appendc(b, '[');
        int first = 1;
        for (const cJSON *c = v->child; c; c = c->next) {
            if (!first) {
                jcs_buf_appendc(b, ',');
            }
            first = 0;
            if (jcs_write_value(b, c) != 0) {
                return -1;
            }
        }
        jcs_buf_appendc(b, ']');
        return 0;
    case cJSON_Object:
        return jcs_write_object(b, v);
    default:
        return -1; /* cJSON_Raw / Invalid cannot be canonicalized */
    }
}

int clc_jcs(const cJSON *v, char **out, size_t *outlen) {
    jcs_buf b;
    jcs_buf_init(&b);
    int rc = jcs_write_value(&b, v);
    if (rc != 0 || b.oom) {
        jcs_buf_free(&b);
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    if (outlen) {
        *outlen = b.len;
    }
    *out = b.p ? b.p : strdup("");
    if (*out == NULL) {
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    (*out)[b.len] = '\0';
    return CLC_OK;
}