/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc.c — C implementation of the CLC-v1 capability language core authorization
 * semantics, aligned to revision CLC-1.20.
 *
 * Reference behaviour is the Go package `github.com/varwof/register/semantics`
 * (const CLCRevision = "CLC-1.20").  Bytes are kept compatible: numbers compare
 * as IEEE-754 doubles, arrays are enum membership sets, objects recurse per key
 * with key closure, and the digest path uses RFC 8785 (JCS) canonical form.
 *
 * parambounds (§6.5), BoundMeet (§6.6), constraints (§8.1), Resolve (§8.5),
 * Intersect (§7), Contains (§13.4) and AuthorizeWithChain (§13.11) are ported
 * 1:1 from the reference package; see clc.h for the public surface.
 *
 * JSON dependency: cJSON (vendored in ../lib/cjson).  This module has NO
 * OpenSSL dependency.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>

#include <cJSON.h>

#include "clc.h"
#include "jcs-priv.h"

/* ── internal error codes ─────────────────────────────────────────────── */

#define MAX_PARAMS_SERIALIZED_BYTES 512
#define MAX_PARAMS_NESTING          32
#define MAX_TIME_WINDOWS            32
#define MAX_CIDR_LIST               32

/* ── small string plumbing ────────────────────────────────────────────── */

static int set_reason(char *buf, size_t rn, const char *code) {
    if (buf && rn > 0) {
        snprintf(buf, rn, "%s", code);
    }
    return 0;
}

static int set_reason_d(char *buf, size_t rn, const char *code,
                        const char *detail) {
    if (buf && rn > 0) {
        snprintf(buf, rn, "%s: %s", code, detail);
    }
    return 0;
}

static char *xstrdup(const char *s) {
    if (s == NULL) {
        return NULL;
    }
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (p == NULL) {
        return NULL;
    }
    memcpy(p, s, n + 1);
    return p;
}

static int str_cmp(const void *a, const void *b) {
    const char *const *pa = a;
    const char *const *pb = b;
    return strcmp(*pa, *pb);
}

/* dedupe + lexical sort of an owned string list (in place); returns the new
 * size.  O(n^2) — fine for the small lists CLC decisions carry. */
static size_t sorted_set_inplace(char **arr, size_t n) {
    if (n > 1) {
        qsort(arr, n, sizeof(char *), str_cmp);
    }
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (w > 0 && strcmp(arr[w - 1], arr[i]) == 0) {
            free(arr[i]);
            continue;
        }
        arr[w++] = arr[i];
    }
    return w;
}

typedef struct {
    char **items;
    size_t n;
    size_t cap;
} strlist;

static int strlist_push(strlist *l, const char *s) {
    if (l->n == l->cap) {
        size_t ncap = l->cap ? l->cap * 2 : 8;
        char **np = realloc(l->items, ncap * sizeof(char *));
        if (np == NULL) {
            return -1;
        }
        l->items = np;
        l->cap = ncap;
    }
    l->items[l->n++] = xstrdup(s);
    return l->items[l->n - 1] ? 0 : -1;
}

/* ── reason / verdict strings ─────────────────────────────────────────── */

const char *clc_reason_string(int code) {
    switch (code) {
    case CLC_OK:                        return "";
    case CLC_E_UNSUPPORTED_WILDCARD:    return "unsupported_wildcard";
    case CLC_E_INVALID_CAPABILITY_ID:   return "invalid_capability_id";
    case CLC_E_MISSING_CAPABILITY_ID:   return "missing_capability_id";
    case CLC_E_INVALID_CONSTRAINT:      return "invalid_constraint";
    case CLC_E_INVALID_PARAMS_NULL:     return "invalid_params_null";
    case CLC_E_PARAMS_MISSING:          return "params_missing";
    case CLC_E_UNDECLARED_PARAM:        return "undeclared_param";
    case CLC_E_CAPABILITY_NOT_AUTHORIZED: return "capability_not_authorized";
    case CLC_E_UNKNOWN_CONSTRAINT:      return "unknown_constraint";
    case CLC_E_DIFFERENT_NAMESPACE:     return "different_namespace";
    case CLC_E_LITERAL_MISMATCH:        return "literal_mismatch";
    case CLC_E_WILDCARD_REQUIRES_TRAILING_SEGMENT: return "wildcard_requires_trailing_segment";
    case CLC_E_PARAMS_EXCEED_GRANT:     return "params_exceed_grant";
    case CLC_E_EMPTY_BOUND_DENIES_CLASS: return "empty_bound_denies_class";
    case CLC_E_NOT_IN_ENUM:             return "not_in_enum";
    case CLC_E_NO_OVERLAP:              return "no_overlap";
    case CLC_E_ABSENT_SOURCE:           return "absent_source";
    case CLC_E_INVALID_PARAMS_DUPLICATE_KEY: return "invalid_params_duplicate_key";
    case CLC_E_INVALID_PARAMS_NUMBER:   return "invalid_params_number";
    case CLC_E_INVALID_PARAMS_SIZE:     return "invalid_params_size";
    case CLC_E_INVALID_PARAMS_BINDING:  return "invalid_params_binding";
    case CLC_E_PARAMS_CARDINALITY:      return "params_cardinality";
    case CLC_E_PARAMS_OUT_OF_RANGE:     return "params_out_of_range";
    case CLC_E_PARAMS_NOT_MULTIPLE:     return "params_not_multiple";
    case CLC_E_UNSUPPORTED_LANGUAGE_REVISION: return "unsupported_language_revision";
    case CLC_E_CHILD_EXCEEDS_PARENT:    return "child_exceeds_parent";
    case CLC_E_PARAMS_NOT_NARROWER:     return "params_not_narrower";
    case CLC_E_INVALID_RESOLUTION:      return "invalid_resolution";
    case CLC_E_INVALID_TIMESTAMP:       return "invalid_timestamp";
    case CLC_E_OBLIGATION_UNKNOWN:      return "obligation_unknown";
    case CLC_E_OBLIGATION_SHAPE:        return "obligation_shape";
    case CLC_E_BAD_CONTENT:             return "bad_content";
    case CLC_E_CONSTRAINT_VIOLATED:     return "constraint_violated";
    default:                            return "bad_content";
    }
}

const char *clc_verdict_string(clc_verdict_t v) {
    switch (v) {
    case CLC_VERDICT_ALLOW:           return "allow";
    case CLC_VERDICT_DENY:            return "deny";
    case CLC_VERDICT_ALLOW_UNRESOLVED: return "allow_unresolved";
    default:                          return "deny";
    }
}

void clc_canonical_reason(const char *reason, char *out, size_t outlen) {
    if (out == NULL || outlen == 0) {
        return;
    }
    if (reason == NULL) {
        out[0] = '\0';
        return;
    }
    const char *colon = strchr(reason, ':');
    size_t n = colon ? (size_t)(colon - reason) : strlen(reason);
    if (n >= outlen) {
        n = outlen - 1;
    }
    memcpy(out, reason, n);
    out[n] = '\0';
}

/* ── JSON helpers / deep copy / equality ──────────────────────────────── */

static cJSON *json_deep_copy(const cJSON *v) {
    if (v == NULL) {
        return NULL;
    }
    switch (v->type & 0xFF) {
    case cJSON_NULL:
        return cJSON_CreateNull();
    case cJSON_False:
        return cJSON_CreateFalse();
    case cJSON_True:
        return cJSON_CreateTrue();
    case cJSON_Number:
        return cJSON_CreateNumber(v->valuedouble);
    case cJSON_String:
        return cJSON_CreateString(v->valuestring ? v->valuestring : "");
    case cJSON_Array: {
        cJSON *a = cJSON_CreateArray();
        for (const cJSON *c = v->child; c; c = c->next) {
            cJSON_AddItemToArray(a, json_deep_copy(c));
        }
        return a;
    }
    case cJSON_Object: {
        cJSON *o = cJSON_CreateObject();
        for (const cJSON *c = v->child; c; c = c->next) {
            cJSON_AddItemToObject(o, c->string ? c->string : "",
                                  json_deep_copy(c));
        }
        return o;
    }
    default:
        return NULL;
    }
}

static size_t json_size(const cJSON *v) {
    size_t n = 0;
    for (const cJSON *c = v ? v->child : NULL; c; c = c->next) {
        n++;
    }
    return n;
}

static const cJSON *json_get(const cJSON *obj, const char *key) {
    if (obj == NULL || !cJSON_IsObject(obj)) {
        return NULL;
    }
    return cJSON_GetObjectItemCaseSensitive(obj, key);
}

/* Go's fmt %v float: strconv.FormatFloat(f, 'g', -1, 64).  NaN → "NaN",
 * ±Inf → "+Inf"/"-Inf", -0 → "-0", else shortest digits with %e (exp<-4 or
 * exp>=6) or %f. */
static int gv_shortest_e(double v, char *digits, size_t dcap, int *exp10,
                         int *frac_len) {
    char buf[48];
    for (int p = 1; p <= 17; p++) {
        int n = snprintf(buf, sizeof buf, "%.*e", p - 1, v);
        if (n < 0) {
            return -1;
        }
        if (strtod(buf, NULL) != v) {
            continue;
        }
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

static int gv_float(double f, char *out, size_t cap) {
    if (isnan(f)) {
        snprintf(out, cap, "NaN");
        return 3;
    }
    if (isinf(f)) {
        snprintf(out, cap, "%sInf", f < 0 ? "-" : "+");
        return f < 0 ? 4 : 4;
    }
    if (f == 0) {
        snprintf(out, cap, "%s0", signbit(f) ? "-" : "");
        return signbit(f) ? 2 : 1;
    }
    int neg = signbit(f);
    char dig[32];
    int exp10, flen;
    if (gv_shortest_e(fabs(f), dig, sizeof dig, &exp10, &flen) < 0) {
        snprintf(out, cap, "?");
        return 1;
    }
    size_t nd = strlen(dig);
    while (nd > 0 && dig[nd - 1] == '0') {
        nd--;
    }
    if (nd == 0) {
        dig[0] = '0';
        nd = 1;
    }
    int exp = exp10;           /* = dp-1 */
    int dp = exp + 1;
    size_t pos = 0;
    if (neg) {
        if (pos + 1 < cap) {
            out[pos++] = '-';
        }
    }
    if (exp < -4 || exp >= 6) {
        /* %e: d[.dddd]e±XX, exponent at least two digits */
        if (pos + 1 < cap) {
            out[pos++] = dig[0];
        }
        if (nd > 1) {
            if (pos + 1 < cap) {
                out[pos++] = '.';
            }
            for (size_t i = 1; i < nd && pos + 1 < cap; i++) {
                out[pos++] = dig[i];
            }
        }
        char esc[32];
        int en = snprintf(esc, sizeof esc, "e%c%d",
                          exp >= 0 ? '+' : '-', abs(exp));
        if (en == 2 + 1 && abs(exp) < 10) {
            /* ensure the two-digit minimum: Go writes e+0X */
            pos = (pos < cap) ? pos : cap - 1;
            if (pos + 1 < cap) {
                out[pos++] = esc[0];
                out[pos++] = esc[1];
                out[pos++] = '0';
                out[pos++] = esc[2];
            }
        } else {
            for (int i = 0; i < en && pos + 1 < cap; i++) {
                out[pos++] = esc[i];
            }
        }
    } else {
        /* %f: integer has dp digits, fraction has max(nd-dp,0) */
        int np = (int)nd - dp;
        if (np < 0) {
            np = 0;
        }
        if (dp > 0) {
            size_t m = (size_t)dp;
            for (size_t i = 0; i < m && pos + 1 < cap; i++) {
                out[pos++] = (i < nd) ? dig[i] : '0';
            }
        } else {
            if (pos + 1 < cap) {
                out[pos++] = '0';
            }
        }
        if (np > 0) {
            if (pos + 1 < cap) {
                out[pos++] = '.';
            }
            for (int i = 0; i < np; i++) {
                int j = dp + i;
                char c = (j >= 0 && (size_t)j < nd) ? dig[j] : '0';
                if (pos + 1 < cap) {
                    out[pos++] = c;
                }
            }
        }
    }
    if (pos < cap) {
        out[pos] = '\0';
    }
    return (int)pos;
}

/* Go fmt %v of a decoded JSON value (map keys sorted by byte order, arrays
 * space-joined, nil → "<nil>", strings raw). */
static void gv_append_value(jcs_buf *b, const cJSON *v);

static int gv_key_cmp(const void *pa, const void *pb) {
    const cJSON *const *a = pa;
    const cJSON *const *b = pb;
    return strcmp((*a)->string ? (*a)->string : "",
                  (*b)->string ? (*b)->string : "");
}

static void gv_append_object(jcs_buf *b, const cJSON *o) {
    size_t n = json_size(o);
    const cJSON **arr = n ? malloc(n * sizeof(cJSON *)) : NULL;
    if (n && arr == NULL) {
        return; /* OOM: reason text is best-effort, never a crash */
    }
    jcs_buf_append(b, "map[", 4);
    size_t i = 0;
    for (const cJSON *c = o->child; c; c = c->next) {
        arr[i++] = c;
    }
    if (n > 1) {
        qsort(arr, n, sizeof(cJSON *), gv_key_cmp);
    }
    for (size_t j = 0; j < n; j++) {
        if (j > 0) {
            jcs_buf_appendc(b, ' ');
        }
        const char *k = arr[j]->string ? arr[j]->string : "";
        jcs_buf_append(b, k, strlen(k));
        jcs_buf_appendc(b, ':');
        gv_append_value(b, arr[j]);
    }
    free(arr);
    jcs_buf_appendc(b, ']');
}

static void gv_append_value(jcs_buf *b, const cJSON *v) {
    if (v == NULL) {
        jcs_buf_append(b, "<nil>", 5);
        return;
    }
    switch (v->type & 0xFF) {
    case cJSON_NULL:
        jcs_buf_append(b, "<nil>", 5);
        break;
    case cJSON_False:
        jcs_buf_append(b, "false", 5);
        break;
    case cJSON_True:
        jcs_buf_append(b, "true", 4);
        break;
    case cJSON_Number: {
        char nb[64];
        int n = gv_float(v->valuedouble, nb, sizeof nb);
        jcs_buf_append(b, nb, (size_t)n);
        break;
    }
    case cJSON_String:
        jcs_buf_append(b, v->valuestring ? v->valuestring : "",
                       v->valuestring ? strlen(v->valuestring) : 0);
        break;
    case cJSON_Array:
        jcs_buf_appendc(b, '[');
        int first = 1;
        for (const cJSON *c = v->child; c; c = c->next) {
            if (!first) {
                jcs_buf_appendc(b, ' ');
            }
            first = 0;
            gv_append_value(b, c);
        }
        jcs_buf_appendc(b, ']');
        break;
    case cJSON_Object:
        gv_append_object(b, v);
        break;
    default:
        jcs_buf_append(b, "?", 1);
        break;
    }
}

/* %v equality — exact port of fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b). */
static int govv_eq(const cJSON *a, const cJSON *b) {
    jcs_buf ba, bb;
    jcs_buf_init(&ba);
    jcs_buf_init(&bb);
    gv_append_value(&ba, a);
    gv_append_value(&bb, b);
    int eq = (ba.len == bb.len) &&
             (memcmp(ba.p, bb.p, ba.len) == 0);
    jcs_buf_free(&ba);
    jcs_buf_free(&bb);
    return eq;
}

/* enumEqual: JCS-canonical byte equality with a %v fallback. */
static int enum_eq(const cJSON *a, const cJSON *b) {
    char *ja = NULL, *jb = NULL;
    size_t la = 0, lb = 0;
    int ra = clc_jcs(a, &ja, &la);
    int rb = clc_jcs(b, &jb, &lb);
    if (ra == CLC_OK && rb == CLC_OK) {
        int eq = (la == lb) && (memcmp(ja, jb, la) == 0);
        free(ja);
        free(jb);
        return eq;
    }
    free(ja);
    free(jb);
    return govv_eq(a, b);
}

static int json_is_empty_bound(const cJSON *v) {
    if (v == NULL) {
        return 0;
    }
    if (cJSON_IsArray(v) || cJSON_IsObject(v)) {
        return v->child == NULL;
    }
    return 0;
}

static int has_empty_bound(const cJSON *params) {
    for (const cJSON *c = params ? params->child : NULL; c; c = c->next) {
        if (json_is_empty_bound(c)) {
            return 1;
        }
    }
    return 0;
}

/* IJSON_MAX_INTEGER: binary64's largest exactly representable integer (2^53-1).
 * Rev CLC-1.16 §6.2 step 3: an integer-valued literal above it is refused. */
#define IJSON_MAX_INTEGER_D 9007199254740991.0

/* Exact rational check on the raw literal (no binary64 rounding). */
static int exceeds_ijson_integer_bound(const char *lit, size_t len) {
    size_t i = 0;
    if (i < len && (lit[i] == '-' || lit[i] == '+')) {
        i++;
    }
    size_t int_start = i;
    while (i < len && lit[i] >= '0' && lit[i] <= '9') {
        i++;
    }
    size_t int_end = i;
    size_t frac_start = i, frac_end = i;
    if (i < len && lit[i] == '.') {
        i++;
        frac_start = i;
        while (i < len && lit[i] >= '0' && lit[i] <= '9') {
            i++;
        }
        frac_end = i;
    }
    long long exp = 0;
    if (i < len && (lit[i] == 'e' || lit[i] == 'E')) {
        i++;
        int sign = 1;
        if (i < len && (lit[i] == '+' || lit[i] == '-')) {
            if (lit[i] == '-') {
                sign = -1;
            }
            i++;
        }
        long long e = 0;
        int any = 0;
        while (i < len && lit[i] >= '0' && lit[i] <= '9') {
            any = 1;
            if (e < 100000000) {
                e = e * 10 + (lit[i] - '0');
            }
            i++;
        }
        if (!any) {
            return 0;
        }
        exp = sign * e;
    }
    if (i != len) {
        return 0;
    }
    size_t int_len = int_end - int_start;
    size_t frac_len = frac_end - frac_start;
    size_t total = int_len + frac_len;
    long long point = (long long)int_len + exp;

#define CLC_DIGIT(k) ((k) < (long long)int_len ? lit[int_start + (k)] \
        : lit[frac_start + ((k) - (long long)int_len)])
    for (long long k = point; k < (long long)total; k++) {
        if (CLC_DIGIT(k) != '0') {
            return 0; /* not integer-valued */
        }
    }
    size_t first = total;
    for (size_t k = 0; k < total; k++) {
        if (CLC_DIGIT((long long)k) != '0') {
            first = k;
            break;
        }
    }
    if (first == total) {
        return 0; /* zero */
    }
    long long eff_len = point - (long long)first;
    static const char limit[] = "9007199254740991";
    if (eff_len != 16) {
        return eff_len > 16;
    }
    for (int d = 0; d < 16; d++) {
        long long idx = (long long)first + d;
        char c = idx < (long long)total ? CLC_DIGIT(idx) : '0';
        if (c != limit[d]) {
            return c > limit[d];
        }
    }
#undef CLC_DIGIT
    return 0;
}

static int rejects_nonfinite(const cJSON *v) {
    if (v == NULL) {
        return 0;
    }
    switch (v->type & 0xFF) {
    case cJSON_Number:
        if (!isfinite(v->valuedouble)) {
            return 1;
        }
        if (v->valuedouble == trunc(v->valuedouble) &&
            fabs(v->valuedouble) > IJSON_MAX_INTEGER_D) {
            return 1;
        }
        break;
    case cJSON_Array:
    case cJSON_Object:
        for (const cJSON *c = v->child; c; c = c->next) {
            if (rejects_nonfinite(c)) {
                return 1;
            }
        }
        break;
    default:
        break;
    }
    return 0;
}

/* params depth (§6.2 step 4), params object = level 1. */
static int params_depth(const cJSON *v, int depth) {
    int max = depth;
    if (v == NULL) {
        return max;
    }
    if (cJSON_IsArray(v) || cJSON_IsObject(v)) {
        for (const cJSON *c = v->child; c; c = c->next) {
            int d = params_depth(c, depth + 1);
            if (d > max) {
                max = d;
            }
        }
    }
    return max;
}

/* ── revision handling (§12.1) ────────────────────────────────────────── */

static int parse_revision(const char *rev, int *maj, int *min) {
    if (rev == NULL || strncmp(rev, "CLC-", 4) != 0) {
        return 0;
    }
    const char *rest = rev + 4;
    char *dot = strchr(rest, '.');
    if (dot == NULL || strchr(dot + 1, '.') != NULL) {
        return 0;
    }
    *maj = (int)strtol(rest, NULL, 10);
    *min = (int)strtol(dot + 1, NULL, 10);
    /* strtol accepts junk; re-verify digits-only and non-negative */
    if (*maj < 0 || *min < 0) {
        return 0;
    }
    char *end = NULL;
    long a = strtol(rest, &end, 10);
    if (end != dot) {
        return 0;
    }
    long b = strtol(dot + 1, &end, 10);
    if (*end != '\0') {
        return 0;
    }
    *maj = (int)a;
    *min = (int)b;
    return a >= 0 && b >= 0;
}

int clc_revision_compatible(const char *input_revision) {
    int imaj, imin, cmaj, cmin;
    if (!parse_revision(input_revision, &imaj, &imin) ||
        !parse_revision(CLC_REVISION_STRING, &cmaj, &cmin)) {
        return 0;
    }
    return imaj == cmaj && imin <= cmin;
}

/* ── capability id validation (§2, §3) ────────────────────────────────── */

static int capability_scheme_ok(const char *s) {
    /* §3 scheme grammar: vendor/product-vMAJOR, where the -v<major> suffix is
     * the last segment and the product must not itself contain -v.  The Go
     * reference currently uses the looser regex
     * ^[a-zA-Z0-9-]+/[a-zA-Z0-9-]+-v[0-9]+$ (it accepts a/b-v1-v2); the draft
     * prose rejects that shape.  C follows the prose; see
     * docs/clc-conformance-notes.md for the recorded divergence. */
    const char *slash = strchr(s, '/');
    if (slash == NULL || slash == s || strchr(slash + 1, '/') != NULL) {
        return 0;
    }
    for (const char *p = s; p < slash; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-')) {
            return 0;
        }
    }
    const char *prod_start = slash + 1;
    const char *dashv = NULL;
    for (const char *p = prod_start; *p; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-')) {
            return 0;
        }
        if (c == '-' && p[1] == 'v' && dashv == NULL) {
            dashv = p;
        }
    }
    if (dashv == NULL) {
        return 0;
    }
    const char *v = dashv + 2;
    if (*v == '\0') {
        return 0;
    }
    for (const char *p = v; *p; p++) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
    }
    return 1;
}

int clc_scheme_valid(const char *scheme) {
    return capability_scheme_ok(scheme);
}

int clc_validate_capability_id(const char *id) {
    if (id == NULL || id[0] == '\0') {
        return CLC_E_MISSING_CAPABILITY_ID;
    }
    if (strcmp(id, "*") == 0) {
        return CLC_E_UNSUPPORTED_WILDCARD;
    }
    if (strstr(id, "**") != NULL) {
        return CLC_E_UNSUPPORTED_WILDCARD;
    }
    if (strchr(id, '{') != NULL || strchr(id, '}') != NULL ||
        strchr(id, '[') != NULL || strchr(id, ']') != NULL) {
        return CLC_E_UNSUPPORTED_WILDCARD;
    }
    size_t nparts = 0;
    const char *segs[64];
    const char *p = id;
    while (p != NULL && *p) {
        if (nparts >= 64) {
            return CLC_E_INVALID_CAPABILITY_ID;
        }
        segs[nparts++] = p;
        const char *next = strchr(p, ':');
        if (next == NULL) {
            break;
        }
        p = next + 1;
    }
    for (size_t i = 0; i < nparts; i++) {
        const char *seg = segs[i];
        const char *end = (i + 1 < nparts)
                              ? (segs[i + 1] - 1)
                              : (seg + strlen(seg));
        if (memchr(seg, '*', (size_t)(end - seg)) != NULL) {
            if (!(end - seg == 1 && *seg == '*')) {
                return CLC_E_UNSUPPORTED_WILDCARD;
            }
            if (i != nparts - 1) {
                return CLC_E_UNSUPPORTED_WILDCARD;
            }
            /* §3: a trailing * needs a non-empty action before it. */
            if (nparts < 3) {
                return CLC_E_UNSUPPORTED_WILDCARD;
            }
        }
    }
    if (nparts < 2) {
        return CLC_E_INVALID_CAPABILITY_ID;
    }
    size_t first_len = (size_t)(segs[1] - 1 - segs[0]);
    char *scheme = malloc(first_len + 1);
    if (scheme == NULL) {
        return CLC_E_BAD_CONTENT;
    }
    memcpy(scheme, segs[0], first_len);
    scheme[first_len] = '\0';
    int ok = capability_scheme_ok(scheme);
    free(scheme);
    return ok ? CLC_OK : CLC_E_INVALID_CAPABILITY_ID;
}

/* ── ID coverage (§5.1, §9.3 layers 3-4) ──────────────────────────────── */

static size_t split_colons(const char *id, const char **segs, size_t max) {
    size_t n = 0;
    const char *p = id;
    while (p != NULL && *p) {
        if (n >= max) {
            return n;
        }
        segs[n++] = p;
        const char *next = strchr(p, ':');
        if (next == NULL) {
            break;
        }
        p = next + 1;
    }
    return n;
}

static size_t seg_len(const char *seg) {
    const char *c = strchr(seg, ':');
    return c ? (size_t)(c - seg) : strlen(seg);
}

static int seg_eq(const char *a, const char *b) {
    size_t al = seg_len(a), bl = seg_len(b);
    return al == bl && memcmp(a, b, al) == 0;
}

static int namespace_of(const char *id, char *out, size_t outlen) {
    const char *segs[4];
    size_t n = split_colons(id, segs, 4);
    (void)n;
    size_t slack = seg_len(segs[0]) + 1 + seg_len(segs[1]);
    if (slack >= outlen) {
        return -1;
    }
    size_t l0 = seg_len(segs[0]);
    size_t l1 = seg_len(segs[1]);
    memcpy(out, segs[0], l0);
    out[l0] = ':';
    memcpy(out + l0 + 1, segs[1], l1);
    out[l0 + 1 + l1] = '\0';
    return 0;
}

static int match_id(const char *grant_id, const char *op_id) {
    char gn[128], on[128];
    if (namespace_of(grant_id, gn, sizeof gn) != 0 ||
        namespace_of(op_id, on, sizeof on) != 0) {
        return CLC_E_BAD_CONTENT;
    }
    if (strcmp(gn, on) != 0) {
        return CLC_E_DIFFERENT_NAMESPACE;
    }
    const char *gsegs[64], *osegs[64];
    size_t g = split_colons(grant_id, gsegs, 64);
    size_t o = split_colons(op_id, osegs, 64);
    if (g != o) {
        const char *gp = gsegs[g - 1];
        if (seg_len(gp) == 1 && gp[0] == '*') {
            if (o <= g - 1) {
                return CLC_E_WILDCARD_REQUIRES_TRAILING_SEGMENT;
            }
            for (size_t i = 0; i + 1 < g; i++) {
                if (!seg_eq(gsegs[i], osegs[i])) {
                    return CLC_E_LITERAL_MISMATCH;
                }
            }
            return CLC_OK;
        }
        return CLC_E_LITERAL_MISMATCH;
    }
    for (size_t i = 0; i < g; i++) {
        const char *gl = gsegs[i];
        size_t glen = seg_len(gl);
        if (glen == 1 && gl[0] == '*') {
            if (i == g - 1) {
                return CLC_OK;
            }
            return CLC_E_LITERAL_MISMATCH;
        }
        if (!seg_eq(gl, osegs[i])) {
            return CLC_E_LITERAL_MISMATCH;
        }
    }
    return CLC_OK;
}

/* ── decoded-object validation (§5.2, §6.2 step 4/6) ──────────────────── */

/* Recursive duplicate-member search over a decoded cJSON tree.  Go's
 * json.Unmarshal silently keeps the last duplicate; cJSON preserves both and
 * json_get() would read the first, so the port must refuse the ambiguity at
 * the decoded boundary (fail-closed, same code as the raw path).  Returns the
 * first duplicated member name, or NULL. */
static const char *duplicate_member_key(const cJSON *v) {
    if (v == NULL) {
        return NULL;
    }
    if (cJSON_IsArray(v)) {
        for (const cJSON *it = v->child; it != NULL; it = it->next) {
            const char *d = duplicate_member_key(it);
            if (d != NULL) {
                return d;
            }
        }
        return NULL;
    }
    if (!cJSON_IsObject(v)) {
        return NULL;
    }
    for (const cJSON *a = v->child; a != NULL; a = a->next) {
        if (a->string != NULL) {
            for (const cJSON *b = a->next; b != NULL; b = b->next) {
                if (b->string != NULL && strcmp(a->string, b->string) == 0) {
                    return a->string;
                }
            }
        }
        const char *d = duplicate_member_key(a);
        if (d != NULL) {
            return d;
        }
    }
    return NULL;
}

static int validate_object_params(const cJSON *obj, char *reason, size_t rn) {
    if (obj == NULL) {
        return CLC_OK;
    }
    const char *dup = duplicate_member_key(obj);
    if (dup != NULL) {
        set_reason_d(reason, rn, "invalid_params_duplicate_key",
                     dup[0] != '\0' ? dup : "(empty key)");
        return CLC_E_INVALID_PARAMS_DUPLICATE_KEY;
    }
    if (params_depth(obj, 1) > MAX_PARAMS_NESTING) {
        return set_reason(reason, rn, "invalid_params_size"), CLC_E_INVALID_PARAMS_SIZE;
    }
    char *canon = NULL;
    size_t len = 0;
    int rc = clc_jcs(obj, &canon, &len);
    if (rc != CLC_OK) {
        return set_reason(reason, rn, "invalid_params_number"), CLC_E_INVALID_PARAMS_NUMBER;
    }
    if (len > MAX_PARAMS_SERIALIZED_BYTES) {
        set_reason(reason, rn, "invalid_params_size");
        free(canon);
        return CLC_E_INVALID_PARAMS_SIZE;
    }
    free(canon);
    return CLC_OK;
}

static int validate_null_and_finite(const cJSON *params, char *reason,
                                    size_t rn) {
    for (const cJSON *c = params ? params->child : NULL; c; c = c->next) {
        if (cJSON_IsNull(c)) {
            set_reason_d(reason, rn, "invalid_params_null",
                         c->string ? c->string : "");
            return CLC_E_INVALID_PARAMS_NULL;
        }
    }
    if (rejects_nonfinite(params)) {
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    return CLC_OK;
}

int clc_validate_grant_params(const cJSON *params, char *reason, size_t rn) {
    int rc = validate_object_params(params, reason, rn);
    if (rc != CLC_OK) {
        return rc;
    }
    return validate_null_and_finite(params, reason, rn);
}

int clc_validate_operation_params(const cJSON *params, char *reason,
                                  size_t rn) {
    return clc_validate_grant_params(params, reason, rn);
}

/* ── §6.2 raw JSON text boundary (clc_validate_raw_params) ───────────────
 * Port of the reference ValidateRawParams + walkParamsValue.  A decoded map
 * drops duplicate keys and cannot carry non-finite numbers, so the raw text
 * is the only place those §6.2 rejections can still be seen.  Rejection
 * order: (1) lone surrogate escape -> invalid_params_number,
 * (2) invalid UTF-8 octets -> invalid_params_number, (3) non-object /
 * empty / missing '{' -> invalid_params_number, (4) walk: depth > 32 ->
 * invalid_params_size (short-circuits), any other walk error ->
 * invalid_params_number, (5) trailing token -> invalid_params_number,
 * (6) JCS-form byte count > 512 -> invalid_params_size, (7) duplicate key ->
 * invalid_params_duplicate_key, (8) invalid number shape/precision ->
 * invalid_params_number. */

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int hex4_at(const char *s, size_t n, size_t off, unsigned long *out) {
    if (off + 4 > n) {
        return -1;
    }
    unsigned long v = 0;
    for (size_t i = 0; i < 4; i++) {
        int d = hex_val(s[off + i]);
        if (d < 0) {
            return -1;
        }
        v = (v << 4) | (unsigned long)d;
    }
    *out = v;
    return 0;
}

/* Refuse a lone surrogate escape before decoding: encoding/json would
 * substitute U+FFFD, so the §6.2 item 7 distinction only exists in the raw
 * text.  Returns 1 when the text must be refused. */
static int scan_surrogate_escapes(const char *s, size_t n) {
    int in_string = 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!in_string) {
            if (c == '"') {
                in_string = 1;
            }
            continue;
        }
        switch (c) {
        case '"':
            in_string = 0;
            break;
        case '\\':
            if (i + 1 >= n) {
                return 0; /* truncated escape: the decoder reports it */
            }
            if (s[i + 1] != 'u') {
                i++; /* simple escape: step over the escaped character */
                continue;
            }
            unsigned long hi;
            if (hex4_at(s, n, i + 2, &hi) != 0) {
                return 0; /* malformed escape: the decoder reports it */
            }
            if (hi >= 0xDC00 && hi <= 0xDFFF) {
                return 1; /* lone low surrogate */
            }
            if (hi >= 0xD800 && hi <= 0xDBFF) {
                if (i + 12 > n || s[i + 6] != '\\' || s[i + 7] != 'u') {
                    return 1; /* high without a low */
                }
                unsigned long lo;
                if (hex4_at(s, n, i + 8, &lo) != 0 || lo < 0xDC00 ||
                    lo > 0xDFFF) {
                    return 1;
                }
                i += 11; /* consume the pair */
            } else {
                i += 5;
            }
            break;
        }
    }
    return 0;
}

/* Encode a code point as forced-canonical UTF-8 (surrogates already combined
 * by the caller; input is hence never a surrogate). */
static void append_utf8(jcs_buf *b, unsigned long cp) {
    char t[4];
    size_t l;
    if (cp < 0x80) {
        t[0] = (char)cp;
        l = 1;
    } else if (cp < 0x800) {
        t[0] = (char)(0xC0 | (cp >> 6));
        t[1] = (char)(0x80 | (cp & 0x3F));
        l = 2;
    } else if (cp < 0x10000) {
        t[0] = (char)(0xE0 | (cp >> 12));
        t[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        t[2] = (char)(0x80 | (cp & 0x3F));
        l = 3;
    } else {
        t[0] = (char)(0xF0 | (cp >> 18));
        t[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        t[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        t[3] = (char)(0x80 | (cp & 0x3F));
        l = 4;
    }
    jcs_buf_append(b, t, l);
}

/* Go strings.TrimSpace (unicode.IsSpace) leading/trailing UTF-8 whitespace
 * includes a few non-ASCII runes; the encoder's inter-token whitespace is the
 * four JSON space chars. */
static int rune_is_trimspace(const unsigned char *s, size_t n, size_t pos,
                             size_t *len) {
    if (s[pos] < 0x80) {
        switch (s[pos]) {
        case ' ':
        case '\t':
        case '\n':
        case '\v':
        case '\f':
        case '\r':
            *len = 1;
            return 1;
        default:
            return 0;
        }
    }
    if (pos + 2 <= n && s[pos] == 0xC2 &&
        (s[pos + 1] == 0x85 || s[pos + 1] == 0xA0)) {
        *len = 2;
        return 1;
    }
    if (pos + 3 <= n && s[pos] == 0xE1 && s[pos + 1] == 0x9A &&
        s[pos + 2] == 0x80) {
        *len = 3;
        return 1;
    }
    if (pos + 3 <= n && s[pos] == 0xE2) {
        unsigned char c1 = s[pos + 1], c2 = s[pos + 2];
        if (c1 == 0x80 &&
            ((c2 >= 0x80 && c2 <= 0x8A) || c2 == 0xA8 || c2 == 0xA9 ||
             c2 == 0xAF)) {
            *len = 3;
            return 1;
        }
        if (c1 == 0x81 && c2 == 0x9F) {
            *len = 3;
            return 1;
        }
        return 0;
    }
    if (pos + 3 <= n && s[pos] == 0xE3 && s[pos + 1] == 0x80 &&
        s[pos + 2] == 0x80) {
        *len = 3;
        return 1;
    }
    if (pos + 3 <= n && s[pos] == 0xEF && s[pos + 1] == 0xBB &&
        s[pos + 2] == 0xBF) {
        *len = 3;
        return 1;
    }
    return 0;
}

static void trim_bounds(const char *s, size_t n, size_t *start, size_t *end) {
    size_t a = 0, b = n;
    while (a < b) {
        size_t l;
        if (rune_is_trimspace((const unsigned char *)s, n, a, &l)) {
            a += l;
        } else {
            break;
        }
    }
    while (b > a) {
        size_t l;
        if (rune_is_trimspace((const unsigned char *)s, n, b - 1, &l)) {
            b -= l;
        } else {
            break;
        }
    }
    *start = a;
    *end = b;
}

/* JSON inter-token whitespace: exactly space / \t / \n / \r. */
static void skip_json_ws(const char *s, size_t n, size_t *pos) {
    while (*pos < n &&
           (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\n' ||
            s[*pos] == '\r')) {
        (*pos)++;
    }
}

typedef struct {
    const char *s;
    size_t      n;
    size_t      pos;
} rscan;

typedef struct {
    jcs_buf buf;         /* received-order JCS re-serialization (§6.2 size) */
    int     has_dup;
    char    dup_key[64];
    int     has_num;
    char    num_lit[64];
    int     has_nul;     /* a decoded string carries U+0000 (unrepresentable) */
} rwalk;

/* Decode a JSON string at r->pos into `dec` (valid UTF-8).  0 ok, -1 error. */
static int read_string(rscan *r, jcs_buf *dec) {
    if (r->pos >= r->n || r->s[r->pos] != '"') {
        return -1;
    }
    r->pos++;
    jcs_buf_init(dec);
    while (r->pos < r->n) {
        char c = r->s[r->pos];
        if (c == '"') {
            r->pos++;
            return 0;
        }
        if (c == '\\') {
            r->pos++;
            if (r->pos >= r->n) {
                return -1;
            }
            char e = r->s[r->pos];
            switch (e) {
            case '"':
                jcs_buf_appendc(dec, '"');
                r->pos++;
                break;
            case '\\':
                jcs_buf_appendc(dec, '\\');
                r->pos++;
                break;
            case '/':
                jcs_buf_appendc(dec, '/');
                r->pos++;
                break;
            case 'b':
                jcs_buf_appendc(dec, '\b');
                r->pos++;
                break;
            case 'f':
                jcs_buf_appendc(dec, '\f');
                r->pos++;
                break;
            case 'n':
                jcs_buf_appendc(dec, '\n');
                r->pos++;
                break;
            case 'r':
                jcs_buf_appendc(dec, '\r');
                r->pos++;
                break;
            case 't':
                jcs_buf_appendc(dec, '\t');
                r->pos++;
                break;
            case 'u': {
                unsigned long cp;
                if (hex4_at(r->s, r->n, r->pos + 1, &cp) != 0) {
                    return -1;
                }
                r->pos += 5;
                if (cp >= 0xD800UL && cp <= 0xDBFFUL) {
                    if (r->pos + 1 >= r->n || r->s[r->pos] != '\\' ||
                        r->s[r->pos + 1] != 'u') {
                        return -1;
                    }
                    unsigned long lo;
                    if (hex4_at(r->s, r->n, r->pos + 2, &lo) != 0 ||
                        lo < 0xDC00UL || lo > 0xDFFFUL) {
                        return -1;
                    }
                    cp = 0x10000UL + ((cp - 0xD800UL) << 10) +
                         (lo - 0xDC00UL);
                    r->pos += 6;
                    append_utf8(dec, cp);
                } else if (cp >= 0xDC00UL && cp <= 0xDFFFUL) {
                    return -1;
                } else {
                    append_utf8(dec, cp);
                }
                break;
            }
            default:
                return -1;
            }
            continue;
        }
        if ((unsigned char)c < 0x20) {
            return -1;
        }
        jcs_buf_appendc(dec, c);
        r->pos++;
    }
    return -1;
}

/* Strict JSON number literal read; *val is the parsed double (locale-robust:
 * the token is pure ASCII and NUL-terminated before strtod). */
static int read_number_token(rscan *r, size_t *lstart, size_t *lend,
                             double *val) {
    size_t start = r->pos;
    if (r->pos < r->n && r->s[r->pos] == '-') {
        r->pos++;
    }
    if (r->pos >= r->n) {
        return -1;
    }
    if (r->s[r->pos] == '0') {
        r->pos++;
        if (r->pos < r->n && r->s[r->pos] >= '0' && r->s[r->pos] <= '9') {
            return -1; /* leading zeros */
        }
    } else if (r->s[r->pos] >= '1' && r->s[r->pos] <= '9') {
        while (r->pos < r->n && r->s[r->pos] >= '0' && r->s[r->pos] <= '9') {
            r->pos++;
        }
    } else {
        return -1;
    }
    if (r->pos < r->n && r->s[r->pos] == '.') {
        r->pos++;
        if (r->pos >= r->n || r->s[r->pos] < '0' || r->s[r->pos] > '9') {
            return -1;
        }
        while (r->pos < r->n && r->s[r->pos] >= '0' && r->s[r->pos] <= '9') {
            r->pos++;
        }
    }
    if (r->pos < r->n && (r->s[r->pos] == 'e' || r->s[r->pos] == 'E')) {
        r->pos++;
        if (r->pos < r->n && (r->s[r->pos] == '+' || r->s[r->pos] == '-')) {
            r->pos++;
        }
        if (r->pos >= r->n || r->s[r->pos] < '0' || r->s[r->pos] > '9') {
            return -1;
        }
        while (r->pos < r->n && r->s[r->pos] >= '0' && r->s[r->pos] <= '9') {
            r->pos++;
        }
    }
    *lstart = start;
    *lend = r->pos;
    size_t tl = *lend - *lstart;
    char *c = malloc(tl + 1);
    if (c == NULL) {
        return -1;
    }
    memcpy(c, r->s + *lstart, tl);
    c[tl] = '\0';
    *val = strtod(c, NULL);
    free(c);
    return 0;
}

/* Go checkParamsNumber significantDigits: count significant digits in the
 * literal (exponent stripped, '-' removed, leading/trailing zeros trimmed). */
static int significant_digits(const char *lit, size_t len) {
    size_t end = len;
    for (size_t i = 0; i < len; i++) {
        if (lit[i] == 'e' || lit[i] == 'E') {
            end = i;
            break;
        }
    }
    size_t start = 0;
    if (end > start && lit[start] == '-') {
        start++;
    }
    size_t dl = 0;
    for (size_t i = start; i < end; i++) {
        if (lit[i] != '.') {
            dl++;
        }
    }
    if (dl == 0) {
        return 0;
    }
    char *dig = malloc(dl);
    if (dig == NULL) {
        return 0;
    }
    size_t d = 0;
    for (size_t i = start; i < end; i++) {
        if (lit[i] != '.') {
            dig[d++] = lit[i];
        }
    }
    size_t lo = 0;
    while (lo < dl && dig[lo] == '0') {
        lo++;
    }
    size_t hi = dl;
    while (hi > lo && dig[hi - 1] == '0') {
        hi--;
    }
    int out = (int)(hi - lo);
    free(dig);
    return out;
}

static void strlist_free_strs(strlist *l) {
    for (size_t i = 0; i < l->n; i++) {
        free(l->items[i]);
    }
    free(l->items);
}

/* Walk the params value re-serializing compact canonical text while checking
 * depth (1 = size), duplicate keys and number shapes.  0 ok, 1 too deep,
 * -1 malformed. */
static int walk_value(rscan *r, rwalk *st, int depth) {
    skip_json_ws(r->s, r->n, &r->pos);
    if (r->pos >= r->n) {
        return -1;
    }
    char c = r->s[r->pos];
    if (c == '{') {
        if (depth > MAX_PARAMS_NESTING) {
            return 1;
        }
        r->pos++;
        jcs_buf_appendc(&st->buf, '{');
        skip_json_ws(r->s, r->n, &r->pos);
        if (r->pos < r->n && r->s[r->pos] == '}') {
            r->pos++;
            jcs_buf_appendc(&st->buf, '}');
            return 0;
        }
        strlist keys = {0};
        for (;;) {
            skip_json_ws(r->s, r->n, &r->pos);
            if (r->pos >= r->n || r->s[r->pos] != '"') {
                goto object_fail;
            }
            jcs_buf kbuf;
            if (read_string(r, &kbuf) != 0) {
                jcs_buf_free(&kbuf);
                goto object_fail;
            }
            size_t klen = kbuf.len;
            if (memchr(kbuf.p, '\0', klen) != NULL) {
                st->has_nul = 1;
            }
            jcs_buf_appendc(&kbuf, '\0'); /* NUL-terminate for strcmp/strdup */
            const char *kp = kbuf.p;
            int dup = 0;
            for (size_t i = 0; i < keys.n; i++) {
                if (strcmp(keys.items[i], kp) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (dup && !st->has_dup) {
                st->has_dup = 1;
                snprintf(st->dup_key, sizeof st->dup_key, "%s", kp);
            }
            if (strlist_push(&keys, kp) != 0) {
                jcs_buf_free(&kbuf);
                strlist_free_strs(&keys);
                return -1;
            }
            if (jcs_write_canonical_string(&st->buf, kp, klen) != 0) {
                jcs_buf_free(&kbuf);
                strlist_free_strs(&keys);
                return -1;
            }
            jcs_buf_free(&kbuf);
            jcs_buf_appendc(&st->buf, ':');
            skip_json_ws(r->s, r->n, &r->pos);
            if (r->pos >= r->n || r->s[r->pos] != ':') {
                goto object_fail;
            }
            r->pos++;
            int rc = walk_value(r, st, depth + 1);
            if (rc != 0) {
                strlist_free_strs(&keys);
                return rc;
            }
            skip_json_ws(r->s, r->n, &r->pos);
            if (r->pos >= r->n) {
                goto object_fail;
            }
            if (r->s[r->pos] == ',') {
                r->pos++;
                skip_json_ws(r->s, r->n, &r->pos);
                if (r->pos >= r->n || r->s[r->pos] == '}') {
                    goto object_fail; /* trailing comma */
                }
                continue;
            }
            if (r->s[r->pos] == '}') {
                r->pos++;
                jcs_buf_appendc(&st->buf, '}');
                strlist_free_strs(&keys);
                return 0;
            }
            goto object_fail;
        }
    object_fail:
        strlist_free_strs(&keys);
        return -1;
    }
    if (c == '[') {
        if (depth > MAX_PARAMS_NESTING) {
            return 1;
        }
        r->pos++;
        jcs_buf_appendc(&st->buf, '[');
        skip_json_ws(r->s, r->n, &r->pos);
        if (r->pos < r->n && r->s[r->pos] == ']') {
            r->pos++;
            jcs_buf_appendc(&st->buf, ']');
            return 0;
        }
        for (;;) {
            int rc = walk_value(r, st, depth + 1);
            if (rc != 0) {
                return rc;
            }
            skip_json_ws(r->s, r->n, &r->pos);
            if (r->pos >= r->n) {
                return -1;
            }
            if (r->s[r->pos] == ',') {
                r->pos++;
                skip_json_ws(r->s, r->n, &r->pos);
                if (r->pos >= r->n || r->s[r->pos] == ']') {
                    return -1; /* trailing comma */
                }
                continue;
            }
            if (r->s[r->pos] == ']') {
                r->pos++;
                jcs_buf_appendc(&st->buf, ']');
                return 0;
            }
            return -1;
        }
    }
    if (c == '"') {
        jcs_buf dec;
        if (read_string(r, &dec) != 0) {
            jcs_buf_free(&dec);
            return -1;
        }
        if (memchr(dec.p, '\0', dec.len) != NULL) {
            st->has_nul = 1;
        }
        int ok = jcs_write_canonical_string(
            &st->buf, dec.p ? dec.p : "", dec.len);
        jcs_buf_free(&dec);
        return ok == 0 ? 0 : -1;
    }
    if (c == 't') {
        if (r->n - r->pos >= 4 && strncmp(r->s + r->pos, "true", 4) == 0) {
            r->pos += 4;
            jcs_buf_append(&st->buf, "true", 4);
            return 0;
        }
        return -1;
    }
    if (c == 'f') {
        if (r->n - r->pos >= 5 && strncmp(r->s + r->pos, "false", 5) == 0) {
            r->pos += 5;
            jcs_buf_append(&st->buf, "false", 5);
            return 0;
        }
        return -1;
    }
    if (c == 'n') {
        if (r->n - r->pos >= 4 && strncmp(r->s + r->pos, "null", 4) == 0) {
            r->pos += 4;
            jcs_buf_append(&st->buf, "null", 4);
            return 0;
        }
        return -1;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        size_t ls, le;
        double val;
        if (read_number_token(r, &ls, &le, &val) != 0) {
            return -1;
        }
        int num_bad = 0;
        if (!isfinite(val) || exceeds_ijson_integer_bound(r->s + ls, le - ls)) {
            num_bad = 1;
        } else if (significant_digits(r->s + ls, le - ls) > 17) {
            num_bad = 1;
        }
        if (num_bad && !st->has_num) {
            st->has_num = 1;
            size_t nn = le - ls;
            if (nn > sizeof st->num_lit - 1) {
                nn = sizeof st->num_lit - 1;
            }
            memcpy(st->num_lit, r->s + ls, nn);
            st->num_lit[nn] = '\0';
        }
        if (isfinite(val)) {
            char numbuf[40];
            int nl = jcs_format_float(val, numbuf, sizeof numbuf);
            if (nl < 0) {
                jcs_buf_append(&st->buf, r->s + ls, le - ls);
            } else {
                jcs_buf_append(&st->buf, numbuf, (size_t)nl);
            }
        } else {
            jcs_buf_append(&st->buf, r->s + ls, le - ls);
        }
        return 0;
    }
    return -1;
}

int clc_validate_raw_params(const char *raw, char *reason, size_t rn) {
    if (raw == NULL) {
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    size_t n = strlen(raw);
    if (scan_surrogate_escapes(raw, n)) {
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    if (!jcs_valid_utf8(raw, n)) {
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    /* §6.2 step 8 (rev CLC-1.16): a leading UTF-8 BOM is not part of a JSON
     * text and is refused before parsing (outranking the size check). */
    if (n >= 3 && (unsigned char)raw[0] == 0xEF &&
        (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) {
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    size_t start, end;
    trim_bounds(raw, n, &start, &end);
    if (end == start || raw[start] != '{') {
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    rscan r;
    r.s = raw;
    r.n = end;
    r.pos = start;
    rwalk st;
    memset(&st, 0, sizeof st);
    jcs_buf_init(&st.buf);
    int rc = walk_value(&r, &st, 1);
    if (rc == 1) {
        jcs_buf_free(&st.buf);
        set_reason(reason, rn, "invalid_params_size");
        return CLC_E_INVALID_PARAMS_SIZE;
    }
    if (rc != 0) {
        jcs_buf_free(&st.buf);
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    skip_json_ws(raw, end, &r.pos);
    if (r.pos != end) {
        jcs_buf_free(&st.buf);
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    if (st.buf.len > MAX_PARAMS_SERIALIZED_BYTES) {
        jcs_buf_free(&st.buf);
        set_reason(reason, rn, "invalid_params_size");
        return CLC_E_INVALID_PARAMS_SIZE;
    }
    if (st.has_nul) {
        /* cJSON carries strings as NUL-terminated C strings, so a decoded
         * U+0000 would silently truncate every later comparison (grant vs
         * operation would read "a" for "a\u0000b").  The Go reference can
         * represent it; this port refuses it fail-closed at the boundary. */
        jcs_buf_free(&st.buf);
        set_reason(reason, rn, "invalid_params_number");
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    if (st.has_dup) {
        set_reason_d(reason, rn, "invalid_params_duplicate_key", st.dup_key);
        jcs_buf_free(&st.buf);
        return CLC_E_INVALID_PARAMS_DUPLICATE_KEY;
    }
    if (st.has_num) {
        set_reason_d(reason, rn, "invalid_params_number", st.num_lit);
        jcs_buf_free(&st.buf);
        return CLC_E_INVALID_PARAMS_NUMBER;
    }
    jcs_buf_free(&st.buf);
    return CLC_OK;
}

/* ── §6.5 bounds grammar ──────────────────────────────────────────────── */

static int bound_optional(const cJSON *b) {
    const cJSON *o = json_get(b, "optional");
    return o != NULL && cJSON_IsBool(o) && cJSON_IsTrue(o);
}

static int validate_bound(const cJSON *b, char *reason, size_t rn) {
    if (b == NULL || !cJSON_IsObject(b)) {
        return set_reason(reason, rn, "invalid_params_binding"), CLC_E_INVALID_PARAMS_BINDING;
    }
    int has_numeric = 0, has_enum = 0, has_nested = 0;
    for (const cJSON *c = b->child; c; c = c->next) {
        const char *k = c->string ? c->string : "";
        if (strcmp(k, "min") == 0 || strcmp(k, "max") == 0 ||
            strcmp(k, "step") == 0) {
            has_numeric = 1;
        } else if (strcmp(k, "enum") == 0 || strcmp(k, "min_items") == 0 ||
                   strcmp(k, "max_items") == 0) {
            has_enum = 1;
        } else if (strcmp(k, "nested") == 0) {
            has_nested = 1;
        } else if (strcmp(k, "optional") == 0) {
            if (!cJSON_IsBool(c)) {
                set_reason_d(reason, rn, "invalid_params_binding",
                             "optional is not a boolean");
                return CLC_E_INVALID_PARAMS_BINDING;
            }
        } else {
            char detail[160];
            snprintf(detail, sizeof detail, "unknown Bound member \"%s\"", k);
            set_reason_d(reason, rn, "invalid_params_binding", detail);
            return CLC_E_INVALID_PARAMS_BINDING;
        }
    }
    int families = (has_numeric ? 1 : 0) + (has_enum ? 1 : 0) +
                   (has_nested ? 1 : 0);
    if (families > 1) {
        set_reason_d(reason, rn, "invalid_params_binding",
                     "mixed bound families");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    for (int i = 0; i < 3; i++) {
        const char *k = i == 0 ? "min" : (i == 1 ? "max" : "step");
        const cJSON *v = json_get(b, k);
        if (v != NULL && !cJSON_IsNumber(v)) {
            char detail[128];
            snprintf(detail, sizeof detail, "%s is not a number", k);
            set_reason_d(reason, rn, "invalid_params_binding", detail);
            return CLC_E_INVALID_PARAMS_BINDING;
        }
    }
    const cJSON *st = json_get(b, "step");
    if (st != NULL && cJSON_IsNumber(st) && st->valuedouble <= 0) {
        set_reason_d(reason, rn, "invalid_params_binding",
                     "step must be positive");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    const cJSON *mn = json_get(b, "min");
    const cJSON *mx = json_get(b, "max");
    if (mn != NULL && cJSON_IsNumber(mn) && mx != NULL && cJSON_IsNumber(mx) &&
        mn->valuedouble > mx->valuedouble) {
        set_reason_d(reason, rn, "invalid_params_binding", "min > max");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    const cJSON *en = json_get(b, "enum");
    if (en != NULL && !cJSON_IsArray(en)) {
        set_reason_d(reason, rn, "invalid_params_binding",
                     "enum is not an array");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    for (int i = 0; i < 2; i++) {
        const char *k = i == 0 ? "min_items" : "max_items";
        const cJSON *v = json_get(b, k);
        if (v != NULL && cJSON_IsNumber(v)) {
            double d = v->valuedouble;
            if (d < 0 || d != trunc(d)) {
                char detail[160];
                snprintf(detail, sizeof detail,
                         "%s is not a non-negative integer", k);
                set_reason_d(reason, rn, "invalid_params_binding", detail);
                return CLC_E_INVALID_PARAMS_BINDING;
            }
        } else if (v != NULL) {
            char detail[160];
            snprintf(detail, sizeof detail,
                     "%s is not a non-negative integer", k);
            set_reason_d(reason, rn, "invalid_params_binding", detail);
            return CLC_E_INVALID_PARAMS_BINDING;
        }
    }
    const cJSON *mnc = json_get(b, "min_items");
    const cJSON *mxc = json_get(b, "max_items");
    if (mnc != NULL && cJSON_IsNumber(mnc) && mxc != NULL &&
        cJSON_IsNumber(mxc) && mnc->valuedouble > mxc->valuedouble) {
        set_reason_d(reason, rn, "invalid_params_binding",
                     "min_items > max_items");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    const cJSON *nested = json_get(b, "nested");
    if (nested != NULL) {
        if (!cJSON_IsObject(nested)) {
            set_reason_d(reason, rn, "invalid_params_binding",
                         "nested is not an object");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        for (const cJSON *c = nested->child; c; c = c->next) {
            int rc = validate_bound(c, reason, rn);
            if (rc != CLC_OK) {
                return rc;
            }
        }
    }
    return CLC_OK;
}

static int validate_param_bounds(const cJSON *bounds, const cJSON *params,
                                 char *reason, size_t rn) {
    if (bounds == NULL) {
        return CLC_OK;
    }
    int rc = validate_object_params(bounds, reason, rn);
    if (rc != CLC_OK) {
        return rc;
    }
    for (const cJSON *c = bounds->child; c; c = c->next) {
        const char *k = c->string ? c->string : "";
        if (k[0] == '\0') {
            set_reason_d(reason, rn, "invalid_params_binding", "empty key");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        if (json_get(params, k) != NULL) {
            char detail[192];
            snprintf(detail, sizeof detail,
                     "%s in both params and param_bounds", k);
            set_reason_d(reason, rn, "invalid_params_binding", detail);
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        int rc2 = validate_bound(c, reason, rn);
        if (rc2 != CLC_OK) {
            return rc2;
        }
    }
    return CLC_OK;
}

/* ── §5.2 value subset ────────────────────────────────────────────────── */

static int value_subset(const cJSON *op_val, const cJSON *grant_val,
                        char *reason, size_t rn) {
    if (op_val == NULL) {
        set_reason(reason, rn, "invalid_params_null");
        return CLC_E_INVALID_PARAMS_NULL;
    }
    if (grant_val == NULL) {
        set_reason(reason, rn, "empty_bound_denies_class");
        return CLC_E_EMPTY_BOUND_DENIES_CLASS;
    }
    switch (grant_val->type & 0xFF) {
    case cJSON_Number: {
        if (!cJSON_IsNumber(op_val)) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        if (op_val->valuedouble > grant_val->valuedouble) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        return CLC_OK;
    }
    case cJSON_String: {
        if (!cJSON_IsString(op_val) ||
            strcmp(op_val->valuestring ? op_val->valuestring : "",
                   grant_val->valuestring ? grant_val->valuestring : "") != 0) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        return CLC_OK;
    }
    case cJSON_True:
    case cJSON_False: {
        if ((grant_val->type & 0xFF) != (op_val->type & 0xFF)) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        return CLC_OK;
    }
    case cJSON_Array: {
        if (grant_val->child == NULL) {
            set_reason(reason, rn, "empty_bound_denies_class");
            return CLC_E_EMPTY_BOUND_DENIES_CLASS;
        }
        cJSON *elems = NULL;
        if (cJSON_IsArray(op_val)) {
            elems = (cJSON *)op_val;
        } else {
            elems = cJSON_CreateArray();
            cJSON_AddItemToArray(elems, json_deep_copy(op_val));
        }
        for (cJSON *o = elems->child; o; o = o->next) {
            int covered = 0;
            for (cJSON *g = grant_val->child; g && !covered; g = g->next) {
                if (enum_eq(o, g)) {
                    covered = 1;
                }
            }
            if (!covered) {
                set_reason(reason, rn, "not_in_enum");
                if (elems != op_val) {
                    cJSON_Delete(elems);
                }
                return CLC_E_NOT_IN_ENUM;
            }
        }
        if (elems != op_val) {
            cJSON_Delete(elems);
        }
        return CLC_OK;
    }
    case cJSON_Object: {
        if (!cJSON_IsObject(op_val)) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        if (grant_val->child == NULL) {
            return CLC_OK;
        }
        for (cJSON *g = grant_val->child; g; g = g->next) {
            const cJSON *ov = json_get(op_val, g->string);
            if (ov == NULL) {
                set_reason(reason, rn, "params_missing");
                return CLC_E_PARAMS_MISSING;
            }
            int rc = value_subset(ov, g, reason, rn);
            if (rc != CLC_OK) {
                return rc;
            }
        }
        for (cJSON *o = op_val->child; o; o = o->next) {
            if (json_get(grant_val, o->string) == NULL) {
                set_reason_d(reason, rn, "undeclared_param",
                             o->string ? o->string : "");
                return CLC_E_UNDECLARED_PARAM;
            }
        }
        return CLC_OK;
    }
    default:
        if (!govv_eq(op_val, grant_val)) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        return CLC_OK;
    }
}

/* ── §6.5 bound subset (boundSubset / numericBound / nestedSubset) ────── */

static int request_cardinality(const cJSON *v) {
    if (v != NULL && cJSON_IsArray(v)) {
        return (int)json_size(v);
    }
    return 1;
}

static int is_multiple_of(double v, double step) {
    if (step == 0) {
        return 0;
    }
    double q = v / step;
    return q == trunc(q) && q * step == v;
}

static int numeric_bound(const cJSON *op_val, const cJSON *b, char *reason,
                         size_t rn) {
    if (op_val == NULL || !cJSON_IsNumber(op_val)) {
        set_reason(reason, rn, "params_exceed_grant");
        return CLC_E_PARAMS_EXCEED_GRANT;
    }
    double f = op_val->valuedouble;
    const cJSON *mn = json_get(b, "min");
    const cJSON *mx = json_get(b, "max");
    const cJSON *st = json_get(b, "step");
    if (mn != NULL && cJSON_IsNumber(mn) && f < mn->valuedouble) {
        set_reason(reason, rn, "params_out_of_range");
        return CLC_E_PARAMS_OUT_OF_RANGE;
    }
    if (mx != NULL && cJSON_IsNumber(mx) && f > mx->valuedouble) {
        set_reason(reason, rn, "params_out_of_range");
        return CLC_E_PARAMS_OUT_OF_RANGE;
    }
    if (st != NULL && cJSON_IsNumber(st) && !is_multiple_of(f, st->valuedouble)) {
        set_reason(reason, rn, "params_not_multiple");
        return CLC_E_PARAMS_NOT_MULTIPLE;
    }
    return CLC_OK;
}

static int bound_subset(const cJSON *op_val, const cJSON *bound, char *reason,
                        size_t rn) {
    if (bound == NULL || !cJSON_IsObject(bound)) {
        set_reason(reason, rn, "invalid_params_binding");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    const cJSON *enum_raw = json_get(bound, "enum");
    if (enum_raw != NULL) {
        if (!cJSON_IsArray(enum_raw)) {
            set_reason(reason, rn, "invalid_params_binding");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        if (enum_raw->child == NULL) {
            set_reason(reason, rn, "empty_bound_denies_class");
            return CLC_E_EMPTY_BOUND_DENIES_CLASS;
        }
        cJSON *elems = NULL;
        if (op_val != NULL && cJSON_IsArray(op_val)) {
            elems = (cJSON *)op_val;
        } else {
            elems = cJSON_CreateArray();
            if (op_val) {
                cJSON_AddItemToArray(elems, json_deep_copy(op_val));
            } else {
                cJSON_AddItemToArray(elems, cJSON_CreateNull());
            }
        }
        for (cJSON *o = elems->child; o; o = o->next) {
            int covered = 0;
            for (cJSON *g = enum_raw->child; g && !covered; g = g->next) {
                if (enum_eq(o, g)) {
                    covered = 1;
                }
            }
            if (!covered) {
                set_reason(reason, rn, "not_in_enum");
                if (elems != op_val) {
                    cJSON_Delete(elems);
                }
                return CLC_E_NOT_IN_ENUM;
            }
        }
        if (elems != op_val) {
            cJSON_Delete(elems);
        }
    }
    const cJSON *mn = json_get(bound, "min_items");
    const cJSON *mx = json_get(bound, "max_items");
    double card = (double)request_cardinality(op_val);
    if (mn != NULL && cJSON_IsNumber(mn) && card < mn->valuedouble) {
        set_reason(reason, rn, "params_cardinality");
        return CLC_E_PARAMS_CARDINALITY;
    }
    if (mx != NULL && cJSON_IsNumber(mx) && card > mx->valuedouble) {
        set_reason(reason, rn, "params_cardinality");
        return CLC_E_PARAMS_CARDINALITY;
    }
    const cJSON *nested_raw = json_get(bound, "nested");
    if (nested_raw != NULL) {
        if (op_val == NULL || !cJSON_IsObject(op_val)) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        if (!cJSON_IsObject(nested_raw)) {
            set_reason(reason, rn, "invalid_params_binding");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        for (cJSON *nb = nested_raw->child; nb; nb = nb->next) {
            const cJSON *ov = json_get(op_val, nb->string);
            if (ov == NULL) {
                if (bound_optional(nb)) {
                    continue;
                }
                set_reason(reason, rn, "params_missing");
                return CLC_E_PARAMS_MISSING;
            }
            int rc = bound_subset(ov, nb, reason, rn);
            if (rc != CLC_OK) {
                return rc;
            }
        }
        for (cJSON *o = op_val->child; o; o = o->next) {
            if (json_get(nested_raw, o->string) == NULL) {
                set_reason_d(reason, rn, "undeclared_param",
                             o->string ? o->string : "");
                return CLC_E_UNDECLARED_PARAM;
            }
        }
        return CLC_OK;
    }
    if (json_get(bound, "min") != NULL || json_get(bound, "max") != NULL ||
        json_get(bound, "step") != NULL) {
        return numeric_bound(op_val, bound, reason, rn);
    }
    return CLC_OK;
}

/* ── §6.5 entailsDeclared ─────────────────────────────────────────────── */

static int entails_declared(const cJSON *op_params, const cJSON *grant_params,
                            const cJSON *grant_bounds, char *reason,
                            size_t rn) {
    for (cJSON *c = grant_params ? grant_params->child : NULL; c; c = c->next) {
        if (json_is_empty_bound(c)) {
            set_reason(reason, rn, "empty_bound_denies_class");
            return CLC_E_EMPTY_BOUND_DENIES_CLASS;
        }
    }
    for (cJSON *c = grant_params ? grant_params->child : NULL; c; c = c->next) {
        if (cJSON_IsNull(c)) {
            set_reason_d(reason, rn, "invalid_params_null",
                         c->string ? c->string : "");
            return CLC_E_INVALID_PARAMS_NULL;
        }
    }
    for (cJSON *c = op_params ? op_params->child : NULL; c; c = c->next) {
        if (cJSON_IsNull(c)) {
            set_reason_d(reason, rn, "invalid_params_null",
                         c->string ? c->string : "");
            return CLC_E_INVALID_PARAMS_NULL;
        }
    }
    /* declared = keys(params) ∪ keys(bounds) — bool presence per key */
    for (cJSON *c = grant_params ? grant_params->child : NULL; c; c = c->next) {
        if (op_params == NULL || json_get(op_params, c->string) == NULL) {
            set_reason(reason, rn, "params_missing");
            return CLC_E_PARAMS_MISSING;
        }
    }
    for (cJSON *c = grant_bounds ? grant_bounds->child : NULL; c; c = c->next) {
        if (bound_optional(c)) {
            continue;
        }
        if (op_params == NULL || json_get(op_params, c->string) == NULL) {
            set_reason(reason, rn, "params_missing");
            return CLC_E_PARAMS_MISSING;
        }
    }
    for (cJSON *c = op_params ? op_params->child : NULL; c; c = c->next) {
        int declared = json_get(grant_params, c->string) != NULL ||
                       json_get(grant_bounds, c->string) != NULL;
        if (!declared) {
            set_reason_d(reason, rn, "undeclared_param",
                         c->string ? c->string : "");
            return CLC_E_UNDECLARED_PARAM;
        }
    }
    for (cJSON *c = grant_params ? grant_params->child : NULL; c; c = c->next) {
        int rc = value_subset(json_get(op_params, c->string), c, reason, rn);
        if (rc != CLC_OK) {
            return rc;
        }
    }
    for (cJSON *c = grant_bounds ? grant_bounds->child : NULL; c; c = c->next) {
        const cJSON *ov = json_get(op_params, c->string);
        if (ov == NULL) {
            continue;
        }
        int rc = bound_subset(ov, c, reason, rn);
        if (rc != CLC_OK) {
            return rc;
        }
    }
    return CLC_OK;
}

/* ── Entails (§5, §9.1) ───────────────────────────────────────────────── */

static int entails_ids(const char *grant_id, const char *op_id) {
    int rc = clc_validate_capability_id(grant_id);
    if (rc != CLC_OK) {
        return rc;
    }
    rc = clc_validate_capability_id(op_id);
    if (rc != CLC_OK) {
        return rc;
    }
    const char *gc = strchr(grant_id, ':');
    const char *oc = strchr(op_id, ':');
    size_t gl = gc ? (size_t)(gc - grant_id) : strlen(grant_id);
    size_t ol = oc ? (size_t)(oc - op_id) : strlen(op_id);
    if (gl != ol || memcmp(grant_id, op_id, gl) != 0) {
        return CLC_E_DIFFERENT_NAMESPACE;
    }
    return match_id(grant_id, op_id);
}

static int reveals_bare_code(int rc, char *reason, size_t rn) {
    set_reason(reason, rn, clc_reason_string(rc));
    return rc;
}

/* Bound-meet helpers communicate via error codes only; the Go reference reads
 * err.Error() so every propagated code must also carry a reason string.  The
 * meet family never emits a richer detail, so the bare code always wins. */
static int meet_guard(int rc, char *reason, size_t rn) {
    if (rc != CLC_OK) {
        set_reason(reason, rn, clc_reason_string(rc));
    }
    return rc;
}

static int entail_impl(const clc_grant_t *grant, const clc_operation_t *op,
                       char *reason, size_t rn) {
    int rc = clc_validate_capability_id(grant->id);
    if (rc != CLC_OK) {
        return reveals_bare_code(rc, reason, rn);
    }
    rc = clc_validate_capability_id(op->id);
    if (rc != CLC_OK) {
        return reveals_bare_code(rc, reason, rn);
    }
    const char *gc = strchr(grant->id, ':');
    const char *oc = strchr(op->id, ':');
    size_t gl = gc ? (size_t)(gc - grant->id) : strlen(grant->id);
    size_t ol = oc ? (size_t)(oc - op->id) : strlen(op->id);
    if (gl != ol || memcmp(grant->id, op->id, gl) != 0) {
        set_reason(reason, rn, "different_namespace");
        return CLC_E_DIFFERENT_NAMESPACE;
    }
    rc = match_id(grant->id, op->id);
    if (rc != CLC_OK) {
        return reveals_bare_code(rc, reason, rn);
    }
    int has_params = grant->params != NULL && json_size(grant->params) > 0;
    int has_bounds = grant->param_bounds != NULL &&
                     json_size(grant->param_bounds) > 0;
    if (!has_params && !has_bounds) {
        return CLC_OK;
    }
    rc = validate_param_bounds(grant->param_bounds, grant->params, reason, rn);
    if (rc != CLC_OK) {
        return rc;
    }
    if (has_params) {
        rc = clc_validate_grant_params(grant->params, reason, rn);
        if (rc != CLC_OK) {
            return rc;
        }
    }
    if (op->params != NULL) {
        rc = clc_validate_operation_params(op->params, reason, rn);
        if (rc != CLC_OK) {
            return rc;
        }
    }
    return entails_declared(op->params, grant->params, grant->param_bounds,
                            reason, rn);
}

int clc_entails(const clc_grant_t *grant, const clc_operation_t *op,
                char *reason, size_t rn) {
    if (grant == NULL || op == NULL || grant->id == NULL || op->id == NULL) {
        set_reason(reason, rn, "bad_content");
        return 0;
    }
    /* entailment is the success of every layer: error code (≠0) is a deny. */
    return entail_impl(grant, op, reason, rn) == CLC_OK;
}

/* ── parse helpers for scalar valueSubset used by Contains ────────────── */

static int contains_within(const cJSON *child_val, const cJSON *parent_bound,
                           char *reason, size_t rn) {
    if (child_val == NULL) {
        set_reason(reason, rn, "invalid_params_null");
        return CLC_E_INVALID_PARAMS_NULL;
    }
    if (parent_bound == NULL) {
        return CLC_OK;
    }
    return value_subset(child_val, parent_bound, reason, rn);
}

static int bound_within(const cJSON *child, const cJSON *parent, char *reason,
                        size_t rn) {
    (void)reason;
    (void)rn;
    if (child == NULL || parent == NULL || !cJSON_IsObject(child) ||
        !cJSON_IsObject(parent)) {
        return CLC_E_PARAMS_NOT_NARROWER;
    }
    if (!bound_optional(parent) && bound_optional(child)) {
        return CLC_E_PARAMS_NOT_NARROWER;
    }
    const cJSON *pn = json_get(parent, "min");
    const cJSON *cn = json_get(child, "min");
    if (pn != NULL && cJSON_IsNumber(pn)) {
        if (cn == NULL || !cJSON_IsNumber(cn) ||
            cn->valuedouble < pn->valuedouble) {
            return CLC_E_PARAMS_NOT_NARROWER;
        }
    }
    const cJSON *px = json_get(parent, "max");
    const cJSON *cx = json_get(child, "max");
    if (px != NULL && cJSON_IsNumber(px)) {
        if (cx == NULL || !cJSON_IsNumber(cx) ||
            cx->valuedouble > px->valuedouble) {
            return CLC_E_PARAMS_NOT_NARROWER;
        }
    }
    const cJSON *ps = json_get(parent, "step");
    const cJSON *cs = json_get(child, "step");
    if (ps != NULL && cJSON_IsNumber(ps)) {
        if (cs == NULL || !cJSON_IsNumber(cs) ||
            !is_multiple_of(cs->valuedouble, ps->valuedouble)) {
            return CLC_E_PARAMS_NOT_NARROWER;
        }
    }
    const cJSON *pe = json_get(parent, "enum");
    const cJSON *ce = json_get(child, "enum");
    if (pe != NULL && cJSON_IsArray(pe)) {
        if (ce == NULL || !cJSON_IsArray(ce)) {
            return CLC_E_PARAMS_NOT_NARROWER;
        }
        for (cJSON *e = ce->child; e; e = e->next) {
            int found = 0;
            for (cJSON *p = pe->child; p && !found; p = p->next) {
                if (enum_eq(e, p)) {
                    found = 1;
                }
            }
            if (!found) {
                return CLC_E_PARAMS_NOT_NARROWER;
            }
        }
    }
    const cJSON *pmn = json_get(parent, "min_items");
    const cJSON *cmn = json_get(child, "min_items");
    if (pmn != NULL && cJSON_IsNumber(pmn)) {
        if (cmn == NULL || !cJSON_IsNumber(cmn) ||
            cmn->valuedouble < pmn->valuedouble) {
            return CLC_E_PARAMS_NOT_NARROWER;
        }
    }
    const cJSON *pmx = json_get(parent, "max_items");
    const cJSON *cmx = json_get(child, "max_items");
    if (pmx != NULL && cJSON_IsNumber(pmx)) {
        if (cmx == NULL || !cJSON_IsNumber(cmx) ||
            cmx->valuedouble > pmx->valuedouble) {
            return CLC_E_PARAMS_NOT_NARROWER;
        }
    }
    const cJSON *pnr = json_get(parent, "nested");
    const cJSON *cnr = json_get(child, "nested");
    if (pnr != NULL && cJSON_IsObject(pnr)) {
        if (cnr == NULL || !cJSON_IsObject(cnr)) {
            return CLC_E_PARAMS_NOT_NARROWER;
        }
        for (cJSON *p = pnr->child; p; p = p->next) {
            const cJSON *c = json_get(cnr, p->string);
            if (c == NULL) {
                return CLC_E_PARAMS_NOT_NARROWER;
            }
            if (bound_within(c, p, reason, rn) != CLC_OK) {
                return CLC_E_PARAMS_NOT_NARROWER;
            }
        }
        for (cJSON *c = cnr->child; c; c = c->next) {
            if (json_get(pnr, c->string) == NULL) {
                return CLC_E_PARAMS_NOT_NARROWER;
            }
        }
    }
    return CLC_OK;
}

/* ── Contains (§13.4) ─────────────────────────────────────────────────── */

int clc_contains(const clc_grant_t *parent, const clc_grant_t *child,
                 char *reason, size_t rn) {
    const clc_grant_t *gs[2] = {parent, child};
    for (int i = 0; i < 2; i++) {
        int rc = clc_validate_capability_id(gs[i]->id);
        if (rc != CLC_OK) {
            return reveals_bare_code(rc, reason, rn);
        }
        if (gs[i]->params != NULL) {
            rc = clc_validate_grant_params(gs[i]->params, reason, rn);
            if (rc != CLC_OK) {
                return rc;
            }
        }
        rc = validate_param_bounds(gs[i]->param_bounds, gs[i]->params, reason,
                                   rn);
        if (rc != CLC_OK) {
            return rc;
        }
    }
    int rc = match_id(parent->id, child->id);
    if (rc != CLC_OK) {
        if (rc == CLC_E_DIFFERENT_NAMESPACE) {
            return reveals_bare_code(rc, reason, rn);
        }
        return reveals_bare_code(CLC_E_CHILD_EXCEEDS_PARENT, reason, rn);
    }
    size_t pl = parent->params ? json_size(parent->params) : 0;
    size_t plb = parent->param_bounds ? json_size(parent->param_bounds) : 0;
    size_t cl = child->params ? json_size(child->params) : 0;
    size_t clb = child->param_bounds ? json_size(child->param_bounds) : 0;
    if (pl == 0 && plb == 0) {
        return CLC_OK;
    }
    if (cl == 0 && clb == 0) {
        return reveals_bare_code(CLC_E_PARAMS_NOT_NARROWER, reason, rn);
    }
    for (cJSON *pv = parent->params ? parent->params->child : NULL; pv;
         pv = pv->next) {
        const cJSON *cv = child->params ? json_get(child->params, pv->string)
                                        : NULL;
        if (!child->params || cv == NULL) {
            return reveals_bare_code(CLC_E_PARAMS_NOT_NARROWER, reason, rn);
        }
        if (contains_within(cv, pv, reason, rn) != CLC_OK) {
            return reveals_bare_code(CLC_E_PARAMS_NOT_NARROWER, reason, rn);
        }
    }
    for (cJSON *pb = parent->param_bounds ? parent->param_bounds->child : NULL;
         pb; pb = pb->next) {
        const cJSON *cb = child->param_bounds
                              ? json_get(child->param_bounds, pb->string)
                              : NULL;
        if (!child->param_bounds || cb == NULL) {
            return reveals_bare_code(CLC_E_PARAMS_NOT_NARROWER, reason, rn);
        }
        if (bound_within(cb, pb, reason, rn) != CLC_OK) {
            return reveals_bare_code(CLC_E_PARAMS_NOT_NARROWER, reason, rn);
        }
    }
    for (cJSON *cv = child->params ? child->params->child : NULL; cv;
         cv = cv->next) {
        if (parent->params == NULL ||
            json_get(parent->params, cv->string) == NULL) {
            return reveals_bare_code(CLC_E_PARAMS_NOT_NARROWER, reason, rn);
        }
    }
    for (cJSON *cb = child->param_bounds ? child->param_bounds->child : NULL;
         cb; cb = cb->next) {
        if (parent->param_bounds == NULL ||
            json_get(parent->param_bounds, cb->string) == NULL) {
            return reveals_bare_code(CLC_E_PARAMS_NOT_NARROWER, reason, rn);
        }
    }
    return CLC_OK;
}

/* ── constraint set helpers (§7 rule 3, §8.4) ─────────────────────────── */

static size_t merge_constraints_char(const char *const *a, size_t an,
                                     const char *const *b, size_t bn,
                                     char ***out) {
    strlist all = {0};
    for (size_t i = 0; i < an; i++) {
        strlist_push(&all, a[i]);
    }
    for (size_t i = 0; i < bn; i++) {
        strlist_push(&all, b[i]);
    }
    all.n = sorted_set_inplace(all.items, all.n);
    *out = all.items;
    return all.n;
}

/* ── §6.6 BoundMeet machinery ─────────────────────────────────────────── */

static const char *bound_family(const cJSON *b) {
    if (b == NULL || !cJSON_IsObject(b)) {
        return "invalid";
    }
    if (json_get(b, "nested") != NULL) {
        return "nested";
    }
    for (int i = 0; i < 3; i++) {
        const char *k = i == 0 ? "enum" : (i == 1 ? "min_items" : "max_items");
        if (json_get(b, k) != NULL) {
            return "enum";
        }
    }
    for (int i = 0; i < 3; i++) {
        const char *k = i == 0 ? "min" : (i == 1 ? "max" : "step");
        if (json_get(b, k) != NULL) {
            return "numeric";
        }
    }
    return "none";
}

typedef struct {
    char       *key;
    const cJSON *val;
} enum_member;

static int mm_key_cmp(const void *pa, const void *pb) {
    const enum_member *a = pa;
    const enum_member *b = pb;
    return strcmp(a->key, b->key);
}

static cJSON *canonical_enum_members(const cJSON *members) {
    size_t n = json_size(members);
    enum_member *list = n ? malloc(n * sizeof(enum_member)) : NULL;
    if (n && list == NULL) {
        return NULL;
    }
    size_t ln = 0;
    for (cJSON *m = members->child; m; m = m->next) {
        char *ck = NULL;
        if (clc_jcs(m, &ck, NULL) != CLC_OK) {
            jcs_buf b;
            jcs_buf_init(&b);
            gv_append_value(&b, m);
            jcs_buf_appendc(&b, '\0');
            ck = b.p;
        }
        int dup = 0;
        for (size_t i = 0; i < ln; i++) {
            if (strcmp(list[i].key, ck) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) {
            free(ck);
            continue;
        }
        list[ln].key = ck;
        list[ln].val = m;
        ln++;
    }
    if (ln > 1) {
        qsort(list, ln, sizeof(enum_member), mm_key_cmp);
    }
    cJSON *out = cJSON_CreateArray();
    for (size_t i = 0; i < ln; i++) {
        cJSON_AddItemToArray(out, json_deep_copy(list[i].val));
        free(list[i].key);
    }
    free(list);
    return out;
}

static int bound_denies_class(const cJSON *b) {
    if (b == NULL || !cJSON_IsObject(b)) {
        return 0;
    }
    const cJSON *e = json_get(b, "enum");
    if (e != NULL && cJSON_IsArray(e) && e->child == NULL) {
        return 1;
    }
    const cJSON *nm = json_get(b, "nested");
    if (nm != NULL && cJSON_IsObject(nm)) {
        for (cJSON *c = nm->child; c; c = c->next) {
            if (bound_denies_class(c)) {
                return 1;
            }
        }
    }
    return 0;
}

static int bounds_deny_class(const cJSON *bounds) {
    for (cJSON *c = bounds ? bounds->child : NULL; c; c = c->next) {
        if (bound_denies_class(c)) {
            return 1;
        }
    }
    return 0;
}

static cJSON *clone_bound_map(const cJSON *bounds) {
    return json_deep_copy(bounds);
}

static cJSON *bound_copy_without_optional(const cJSON *src) {
    cJSON *out = cJSON_CreateObject();
    for (cJSON *c = src->child; c; c = c->next) {
        if (strcmp(c->string, "optional") == 0) {
            continue;
        }
        cJSON_AddItemToObject(out, c->string, json_deep_copy(c));
    }
    return out;
}

static int numeric_meet(const cJSON *a, const cJSON *b, cJSON **out,
                        char *reason, size_t rn) {
    (void)reason;
    (void)rn;
    cJSON *res = cJSON_CreateObject();
    /* min: greatest declared minimum */
    const cJSON *amn = json_get(a, "min"), *bmn = json_get(b, "min");
    double mnv = 0;
    int has_mn = 0;
    if (amn != NULL && cJSON_IsNumber(amn)) {
        mnv = amn->valuedouble;
        if (bmn != NULL && cJSON_IsNumber(bmn) && bmn->valuedouble > mnv) {
            mnv = bmn->valuedouble;
        }
        has_mn = 1;
    } else if (bmn != NULL && cJSON_IsNumber(bmn)) {
        mnv = bmn->valuedouble;
        has_mn = 1;
    }
    if (has_mn) {
        cJSON_AddItemToObject(res, "min", cJSON_CreateNumber(mnv));
    }
    /* max: least declared maximum */
    const cJSON *amx = json_get(a, "max"), *bmx = json_get(b, "max");
    double mxv = 0;
    int has_mx = 0;
    if (amx != NULL && cJSON_IsNumber(amx)) {
        mxv = amx->valuedouble;
        if (bmx != NULL && cJSON_IsNumber(bmx) && bmx->valuedouble < mxv) {
            mxv = bmx->valuedouble;
        }
        has_mx = 1;
    } else if (bmx != NULL && cJSON_IsNumber(bmx)) {
        mxv = bmx->valuedouble;
        has_mx = 1;
    }
    if (has_mx) {
        cJSON_AddItemToObject(res, "max", cJSON_CreateNumber(mxv));
    }
    /* step: the coarser grid if one divides the other exactly */
    const cJSON *as = json_get(a, "step"), *bs = json_get(b, "step");
    int aok = as != NULL && cJSON_IsNumber(as);
    int bok = bs != NULL && cJSON_IsNumber(bs);
    double asv = aok ? as->valuedouble : 0;
    double bsv = bok ? bs->valuedouble : 0;
    if (aok && bok) {
        if (is_multiple_of(asv, bsv)) {
            cJSON_AddItemToObject(res, "step", cJSON_CreateNumber(asv));
        } else if (is_multiple_of(bsv, asv)) {
            cJSON_AddItemToObject(res, "step", cJSON_CreateNumber(bsv));
        } else {
            cJSON_Delete(res);
            return CLC_E_INVALID_PARAMS_BINDING;
        }
    } else if (aok) {
        cJSON_AddItemToObject(res, "step", cJSON_CreateNumber(asv));
    } else if (bok) {
        cJSON_AddItemToObject(res, "step", cJSON_CreateNumber(bsv));
    }
    if (has_mn && has_mx && mnv > mxv) {
        cJSON_Delete(res);
        return CLC_E_NO_OVERLAP;
    }
    *out = res;
    return CLC_OK;
}

static int enum_meet(const cJSON *a, const cJSON *b, cJSON **out,
                     char *reason, size_t rn) {
    (void)rn;
    (void)reason;
    cJSON *res = cJSON_CreateObject();
    const cJSON *ae = json_get(a, "enum"), *be = json_get(b, "enum");
    int aok = ae != NULL && cJSON_IsArray(ae);
    int bok = be != NULL && cJSON_IsArray(be);
    if (aok && bok) {
        cJSON *inter = cJSON_CreateArray();
        for (cJSON *x = ae->child; x; x = x->next) {
            for (cJSON *y = be->child; y; y = y->next) {
                if (enum_eq(x, y)) {
                    cJSON_AddItemToArray(inter, json_deep_copy(x));
                    break;
                }
            }
        }
        if (inter->child == NULL) {
            cJSON_Delete(inter);
            cJSON_Delete(res);
            return CLC_E_NO_OVERLAP;
        }
        cJSON *canon = canonical_enum_members(inter);
        cJSON_Delete(inter);
        cJSON_AddItemToObject(res, "enum", canon);
    } else if (aok) {
        cJSON_AddItemToObject(res, "enum", json_deep_copy(ae));
    } else if (bok) {
        cJSON_AddItemToObject(res, "enum", json_deep_copy(be));
    }
    const cJSON *ami = json_get(a, "min_items"), *bmi = json_get(b, "min_items");
    const cJSON *amx = json_get(a, "max_items"), *bmx = json_get(b, "max_items");
    double mnv = 0;
    int has_mn = 0;
    if (ami != NULL && cJSON_IsNumber(ami)) {
        mnv = ami->valuedouble;
        if (bmi != NULL && cJSON_IsNumber(bmi) && bmi->valuedouble > mnv) {
            mnv = bmi->valuedouble;
        }
        has_mn = 1;
    } else if (bmi != NULL && cJSON_IsNumber(bmi)) {
        mnv = bmi->valuedouble;
        has_mn = 1;
    }
    double mxv = 0;
    int has_mx = 0;
    if (amx != NULL && cJSON_IsNumber(amx)) {
        mxv = amx->valuedouble;
        if (bmx != NULL && cJSON_IsNumber(bmx) && bmx->valuedouble < mxv) {
            mxv = bmx->valuedouble;
        }
        has_mx = 1;
    } else if (bmx != NULL && cJSON_IsNumber(bmx)) {
        mxv = bmx->valuedouble;
        has_mx = 1;
    }
    if (has_mn) {
        cJSON_AddItemToObject(res, "min_items", cJSON_CreateNumber(mnv));
    }
    if (has_mx) {
        cJSON_AddItemToObject(res, "max_items", cJSON_CreateNumber(mxv));
    }
    if (has_mn && has_mx && mnv > mxv) {
        cJSON_Delete(res);
        return CLC_E_NO_OVERLAP;
    }
    *out = res;
    return CLC_OK;
}

static int bound_meet(const cJSON *a, const cJSON *b, cJSON **out,
                      char *reason, size_t rn);

static int nested_meet(const cJSON *a, const cJSON *b, cJSON **out,
                       char *reason, size_t rn) {
    const cJSON *an = json_get(a, "nested"), *bn = json_get(b, "nested");
    if (an == NULL || bn == NULL || !cJSON_IsObject(an) ||
        !cJSON_IsObject(bn)) {
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    if (json_size(an) != json_size(bn)) {
        return CLC_E_NO_OVERLAP;
    }
    cJSON *resn = cJSON_CreateObject();
    for (cJSON *av = an->child; av; av = av->next) {
        const cJSON *bv = json_get(bn, av->string);
        if (bv == NULL) {
            cJSON_Delete(resn);
            return CLC_E_NO_OVERLAP;
        }
        cJSON *m = NULL;
        int rc = bound_meet(av, bv, &m, reason, rn);
        if (rc != CLC_OK) {
            cJSON_Delete(resn);
            return rc;
        }
        cJSON_AddItemToObject(resn, av->string, m);
    }
    cJSON *res = cJSON_CreateObject();
    cJSON_AddItemToObject(res, "nested", resn);
    *out = res;
    return CLC_OK;
}

static int bound_meet(const cJSON *a, const cJSON *b, cJSON **out,
                      char *reason, size_t rn) {
    if (a == NULL || b == NULL || !cJSON_IsObject(a) || !cJSON_IsObject(b)) {
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    int opt = bound_optional(a) && bound_optional(b);
    const char *af = bound_family(a), *bf = bound_family(b);
    if (strcmp(af, "invalid") == 0 || strcmp(bf, "invalid") == 0) {
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    if (strcmp(af, "none") == 0 || strcmp(bf, "none") == 0) {
        const cJSON *src = strcmp(af, "none") == 0 ? b : a;
        cJSON *res = bound_copy_without_optional(src);
        if (opt) {
            cJSON *t = cJSON_CreateTrue();
            cJSON_AddItemToObject(res, "optional", t);
        }
        *out = res;
        return CLC_OK;
    }
    cJSON *res = NULL;
    int rc = CLC_OK;
    if (strcmp(af, "numeric") == 0 && strcmp(bf, "numeric") == 0) {
        rc = numeric_meet(a, b, &res, reason, rn);
    } else if (strcmp(af, "enum") == 0 && strcmp(bf, "enum") == 0) {
        rc = enum_meet(a, b, &res, reason, rn);
    } else if (strcmp(af, "nested") == 0 && strcmp(bf, "nested") == 0) {
        rc = nested_meet(a, b, &res, reason, rn);
    } else if ((strcmp(af, "numeric") == 0 && strcmp(bf, "enum") == 0) ||
               (strcmp(af, "enum") == 0 && strcmp(bf, "numeric") == 0) ||
               strcmp(af, "nested") == 0 || strcmp(bf, "nested") == 0) {
        /* rev CLC-1.15 §6.6: cross-family meets have no sound single-family
         * representation; no_overlap is reserved for same-family empties. */
        return CLC_E_INVALID_PARAMS_BINDING;
    } else {
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    if (rc != CLC_OK) {
        return rc;
    }
    if (opt) {
        cJSON *t = cJSON_CreateTrue();
        cJSON_AddItemToObject(res, "optional", t);
    }
    *out = res;
    return CLC_OK;
}

static int intersect_bounds(const cJSON *a, const cJSON *b, cJSON **out,
                            char *reason, size_t rn) {
    size_t an = a ? json_size(a) : 0;
    size_t bn = b ? json_size(b) : 0;
    if (an == 0 && bn == 0) {
        *out = NULL;
        return CLC_OK;
    }
    if (an == 0) {
        *out = clone_bound_map(b);
        return CLC_OK;
    }
    if (bn == 0) {
        *out = clone_bound_map(a);
        return CLC_OK;
    }
    cJSON *o = clone_bound_map(a);
    for (cJSON *bv = b->child; bv; bv = bv->next) {
        const cJSON *av = json_get(o, bv->string);
        if (av != NULL) {
            cJSON *m = NULL;
            int rc = bound_meet(av, bv, &m, reason, rn);
            if (rc != CLC_OK) {
                cJSON_Delete(o);
                return meet_guard(rc, reason, rn);
            }
            cJSON_ReplaceItemInObjectCaseSensitive(o, bv->string, m);
        } else {
            cJSON_AddItemToObject(o, bv->string, json_deep_copy(bv));
        }
    }
    *out = o;
    return CLC_OK;
}

/* ── Intersect (§7) ───────────────────────────────────────────────────── */

static int grant_copy(const clc_grant_t *src, clc_grant_t *dst);

static int intersect_value(const cJSON *a, const cJSON *b, cJSON **out,
                           char *reason, size_t rn) {
    (void)reason;
    (void)rn;
    if (a == NULL) {
        return CLC_E_NO_OVERLAP;
    }
    switch (a->type & 0xFF) {
    case cJSON_Number: {
        if (!cJSON_IsNumber(b)) {
            return CLC_E_NO_OVERLAP;
        }
        *out = cJSON_CreateNumber(a->valuedouble < b->valuedouble
                                      ? a->valuedouble
                                      : b->valuedouble);
        return CLC_OK;
    }
    case cJSON_Array: {
        if (!cJSON_IsArray(b)) {
            return CLC_E_NO_OVERLAP;
        }
        cJSON *res = cJSON_CreateArray();
        for (cJSON *ai = a->child; ai; ai = ai->next) {
            for (cJSON *bi = b->child; bi; bi = bi->next) {
                if (enum_eq(ai, bi)) {
                    cJSON_AddItemToArray(res, json_deep_copy(ai));
                    break;
                }
            }
        }
        if (res->child == NULL) {
            cJSON_Delete(res);
            return CLC_E_NO_OVERLAP;
        }
        *out = res;
        return CLC_OK;
    }
    case cJSON_Object: {
        if (!cJSON_IsObject(b) || json_size(a) != json_size(b)) {
            return CLC_E_NO_OVERLAP;
        }
        cJSON *res = cJSON_CreateObject();
        for (cJSON *av = a->child; av; av = av->next) {
            const cJSON *bv = json_get(b, av->string);
            if (bv == NULL) {
                cJSON_Delete(res);
                return CLC_E_NO_OVERLAP;
            }
            cJSON *v = NULL;
            int rc = intersect_value(av, bv, &v, reason, rn);
            if (rc != CLC_OK) {
                cJSON_Delete(res);
                return rc;
            }
            cJSON_AddItemToObject(res, av->string, v);
        }
        if (res->child == NULL) {
            cJSON_Delete(res);
            return CLC_E_NO_OVERLAP;
        }
        *out = res;
        return CLC_OK;
    }
    default:
        if (!enum_eq(a, b)) {
            return CLC_E_NO_OVERLAP;
        }
        *out = json_deep_copy(a);
        return CLC_OK;
    }
}

int clc_intersect(const clc_grant_t *grants, size_t n, clc_grant_t *out,
                  char *reason, size_t rn) {
    if (n == 0) {
        set_reason(reason, rn, "absent_source");
        return CLC_E_ABSENT_SOURCE;
    }
    for (size_t i = 0; i < n; i++) {
        if (grants[i].params != NULL && has_empty_bound(grants[i].params)) {
            set_reason(reason, rn, "empty_bound_denies_class");
            return CLC_E_EMPTY_BOUND_DENIES_CLASS;
        }
        if (bounds_deny_class(grants[i].param_bounds)) {
            set_reason(reason, rn, "empty_bound_denies_class");
            return CLC_E_EMPTY_BOUND_DENIES_CLASS;
        }
    }
    /* declaration-site agreement: no key in both params and param_bounds
     * across the sources */
    const char *pk[256];
    size_t pn = 0;
    for (size_t i = 0; i < n; i++) {
        for (cJSON *c = grants[i].params ? grants[i].params->child : NULL; c;
             c = c->next) {
            if (pn < 256) {
                pk[pn++] = c->string;
            }
        }
    }
    for (size_t i = 0; i < n; i++) {
        for (cJSON *c = grants[i].param_bounds ? grants[i].param_bounds->child
                                               : NULL;
             c; c = c->next) {
            for (size_t j = 0; j < pn; j++) {
                if (strcmp(pk[j], c->string) == 0) {
                    set_reason(reason, rn, "invalid_params_binding");
                    return CLC_E_INVALID_PARAMS_BINDING;
                }
            }
        }
    }
    for (size_t i = 0; i < n; i++) {
        if (grants[i].params != NULL) {
            int rc = clc_validate_grant_params(grants[i].params, reason, rn);
            if (rc != CLC_OK) {
                return rc;
            }
        }
        if (grants[i].param_bounds != NULL) {
            int rc = validate_param_bounds(grants[i].param_bounds,
                                           grants[i].params, reason, rn);
            if (rc != CLC_OK) {
                return rc;
            }
        }
    }
    if (grant_copy(&grants[0], out) != CLC_OK) {
        return CLC_E_BAD_CONTENT;
    }
    for (size_t i = 1; i < n; i++) {
        const clc_grant_t *g = &grants[i];
        if (strcmp(out->id, g->id) != 0) {
            if (entails_ids(out->id, g->id) == CLC_OK) {
                char *ni = xstrdup(g->id);
                if (ni == NULL) {
                    return CLC_E_BAD_CONTENT;
                }
                free(out->id);
                out->id = ni;
            } else if (entails_ids(g->id, out->id) != CLC_OK) {
                set_reason(reason, rn, "no_overlap");
                return CLC_E_NO_OVERLAP;
            }
        }
        if (out->params != NULL && g->params != NULL) {
            cJSON *inter = cJSON_CreateObject();
            for (cJSON *rv = out->params->child; rv; rv = rv->next) {
                const cJSON *gv = json_get(g->params, rv->string);
                if (gv != NULL) {
                    cJSON *v = NULL;
                    int rc = intersect_value(rv, gv, &v, reason, rn);
                    if (rc != CLC_OK) {
                        cJSON_Delete(inter);
                        return meet_guard(rc, reason, rn);
                    }
                    cJSON_AddItemToObject(inter, rv->string, v);
                } else {
                    cJSON_AddItemToObject(inter, rv->string,
                                          json_deep_copy(rv));
                }
            }
            for (cJSON *gv = g->params->child; gv; gv = gv->next) {
                if (json_get(out->params, gv->string) == NULL) {
                    cJSON_AddItemToObject(inter, gv->string,
                                          json_deep_copy(gv));
                }
            }
            cJSON_Delete(out->params);
            out->params = inter;
        } else if (g->params != NULL) {
            cJSON_Delete(out->params);
            out->params = json_deep_copy(g->params);
        }
        size_t rbs = out->param_bounds ? json_size(out->param_bounds) : 0;
        size_t gbs = g->param_bounds ? json_size(g->param_bounds) : 0;
        if (rbs > 0 && gbs > 0) {
            cJSON *merged = NULL;
            int rc = intersect_bounds(out->param_bounds, g->param_bounds,
                                      &merged, reason, rn);
            if (rc != CLC_OK) {
                return meet_guard(rc, reason, rn);
            }
            cJSON_Delete(out->param_bounds);
            out->param_bounds = merged;
        } else if (gbs > 0) {
            cJSON_Delete(out->param_bounds);
            out->param_bounds = clone_bound_map(g->param_bounds);
        }
        char **cc = NULL;
        size_t cn = merge_constraints_char(
            (const char *const *)out->constraints, out->nconstraints,
            (const char *const *)g->constraints, g->nconstraints, &cc);
        for (size_t k = 0; k < out->nconstraints; k++) {
            free(out->constraints[k]);
        }
        free(out->constraints);
        out->constraints = cc;
        out->nconstraints = cn;
    }
    return CLC_OK;
}

int clc_constraint_union(const clc_grant_t *chain, size_t n, char ***out,
                         size_t *nout, char *reason, size_t rn) {
    if (n == 0) {
        set_reason(reason, rn, "absent_source");
        return CLC_E_ABSENT_SOURCE;
    }
    strlist all = {0};
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < chain[i].nconstraints; j++) {
            strlist_push(&all, chain[i].constraints[j]);
        }
    }
    all.n = sorted_set_inplace(all.items, all.n);
    *out = all.items ? all.items : NULL;
    if (all.n > 0 && all.items == NULL) {
        return CLC_E_BAD_CONTENT;
    }
    *nout = all.n;
    return CLC_OK;
}

/* ── §6.5 scheme-default materialization ──────────────────────────────── */

int clc_materialize_defaults(const clc_grant_t *grant,
                             const clc_operation_t *op, const cJSON *defaults,
                             clc_operation_t *out) {
    clc_operation_clear(out);
    if (defaults == NULL || json_size(defaults) == 0) {
        clc_operation_set_id(out, op->id);
        clc_operation_set_params(out, json_deep_copy(op->params));
        return CLC_OK;
    }
    cJSON *merged = json_deep_copy(op->params);
    if (merged == NULL) {
        merged = cJSON_CreateObject();
    }
    int injected = 0;
    for (cJSON *d = defaults->child; d; d = d->next) {
        int declared = (grant->params &&
                        json_get(grant->params, d->string) != NULL) ||
                       (grant->param_bounds &&
                        json_get(grant->param_bounds, d->string) != NULL);
        if (!declared) {
            continue;
        }
        if (json_get(merged, d->string) == NULL) {
            cJSON_AddItemToObject(merged, d->string, json_deep_copy(d));
            injected = 1;
        }
    }
    clc_operation_set_id(out, op->id);
    if (!injected) {
        cJSON_Delete(merged);
        clc_operation_set_params(out, json_deep_copy(op->params));
    } else {
        clc_operation_set_params(out, merged);
    }
    return CLC_OK;
}

/* ── §8.1 constraint grammar ──────────────────────────────────────────── */

static int is_strict_json_integer(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    if (s[0] == '0' && s[1] != '\0') {
        return 0;
    }
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
    }
    return 1;
}

/* returns identity length (up to and including second ':'), or -1 */
static long constraint_scheme_type(const char *c, const char **type_out,
                                   size_t *type_len, const char **value_out,
                                   const char **value_end) {
    const char *p1 = strchr(c, ':');
    if (p1 == NULL) {
        return -1;
    }
    const char *p2 = strchr(p1 + 1, ':');
    if (p2 == NULL) {
        return -1;
    }
    *type_out = p1 + 1;
    *type_len = (size_t)(p2 - p1 - 1);
    *value_out = p2 + 1;
    *value_end = c + strlen(c);
    return (long)(p2 - c + 1);
}

static int valid_time_of_day(const char *s) {
    /* ^([01]?[0-9]|2[0-3]):[0-5][0-9](:[0-5][0-9])?$ */
    const char *p = s;
    int h = 0, nc = 0;
    while (nc < 2 && *p >= '0' && *p <= '9') {
        h = h * 10 + (*p - '0');
        p++;
        nc++;
    }
    if (nc == 0 || h > 23 || *p != ':') {
        return 0;
    }
    p++;
    if (!(*p >= '0' && *p <= '5') || !(*(p + 1) >= '0' && *(p + 1) <= '9')) {
        return 0;
    }
    p += 2;
    if (*p == '\0') {
        return 1;
    }
    if (*p != ':') {
        return 0;
    }
    p++;
    if (!(*p >= '0' && *p <= '5') || !(*(p + 1) >= '0' && *(p + 1) <= '9') ||
        *(p + 2) != '\0') {
        return 0;
    }
    return 1;
}

static int seconds_of_day_str(const char *t) {
    int h = 0, m = 0, s = 0;
    const char *p = t;
    while (*p && *p != ':') {
        if (*p < '0' || *p > '9') {
            return 0;
        }
        h = h * 10 + (*p - '0');
        p++;
    }
    if (*p != ':') {
        return 0;
    }
    p++;
    while (*p && *p != ':') {
        if (*p < '0' || *p > '9') {
            return 0;
        }
        m = m * 10 + (*p - '0');
        p++;
    }
    if (*p == ':') {
        p++;
        while (*p) {
            if (*p < '0' || *p > '9') {
                return 0;
            }
            s = s * 10 + (*p - '0');
            p++;
        }
    }
    return h * 3600 + m * 60 + s;
}

static char *trim_dup(const char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') {
        s++;
    }
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                     s[n - 1] == '\n' || s[n - 1] == '\r')) {
        n--;
    }
    char *out = malloc(n + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

static int valid_time_window_json(const char *raw) {
    char *trimmed = trim_dup(raw);
    if (trimmed == NULL || trimmed[0] != '[') {
        free(trimmed);
        return 0;
    }
    const char *ep = NULL;
    cJSON *root = cJSON_ParseWithOpts(trimmed, &ep, 1);
    free(trimmed);
    if (root == NULL || !cJSON_IsArray(root)) {
        cJSON_Delete(root);
        return 0;
    }
    size_t n = json_size(root);
    if (n == 0 || n > MAX_TIME_WINDOWS) {
        cJSON_Delete(root);
        return 0;
    }
    int prev_end = -1;
    for (cJSON *seg = root->child; seg; seg = seg->next) {
        if (!cJSON_IsObject(seg) || json_size(seg) != 2) {
            cJSON_Delete(root);
            return 0;
        }
        const cJSON *start = json_get(seg, "start");
        const cJSON *end = json_get(seg, "end");
        if (start == NULL || end == NULL || !cJSON_IsString(start) ||
            !cJSON_IsString(end)) {
            cJSON_Delete(root);
            return 0;
        }
        const char *ss = start->valuestring;
        const char *es = end->valuestring;
        if (!valid_time_of_day(ss) || !valid_time_of_day(es)) {
            cJSON_Delete(root);
            return 0;
        }
        int ssod = seconds_of_day_str(ss);
        int esod = seconds_of_day_str(es);
        if (strcmp(es, "00:00") == 0) {
            esod = 86400;
        }
        if (ssod >= esod) {
            cJSON_Delete(root);
            return 0;
        }
        if (strcmp(ss, "00:00") == 0 && strcmp(es, "00:00") == 0) {
            cJSON_Delete(root);
            return 0;
        }
        if (prev_end >= 0 && ssod < prev_end) {
            cJSON_Delete(root);
            return 0;
        }
        prev_end = esod;
    }
    cJSON_Delete(root);
    return 1;
}

static int valid_ipv6_shape(const char *s) {
    if (s[0] == '\0') {
        return 0;
    }
    for (const char *p = s; *p; p++) {
        char c = *p;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F') || c == ':')) {
            return 0;
        }
    }
    return 1;
}

static int valid_ipv4_octets(const char *ip) {
    const char *p = ip;
    int octets = 0;
    while (*p) {
        const char *start = p;
        while (*p && *p != '.') {
            if (*p < '0' || *p > '9') {
                return 0;
            }
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len == 0 || len > 3) {
            return 0;
        }
        long v = 0;
        for (size_t i = 0; i < len; i++) {
            v = v * 10 + (start[i] - '0');
        }
        if (v < 0 || v > 255) {
            return 0;
        }
        octets++;
        if (*p == '.') {
            p++;
        }
    }
    return octets == 4;
}

static int valid_cidr_string(const char *s) {
    const char *slash = strrchr(s, '/');
    if (slash == NULL || slash == s || slash[1] == '\0') {
        return 0;
    }
    size_t iplen = (size_t)(slash - s);
    const char *prefix = slash + 1;
    if (!is_strict_json_integer(prefix)) {
        return 0;
    }
    long mask = strtol(prefix, NULL, 10);
    if (mask < 0 || mask > 128) {
        return 0;
    }
    if (memchr(s, ':', iplen) != NULL) {
        size_t ipl = iplen;
        if (ipl > 0 && s[ipl - 1] == ':') {
            if (!(ipl >= 2 && s[ipl - 2] == ':')) {
                return 0;
            }
        }
        char *ip = malloc(iplen + 1);
        if (ip == NULL) {
            return 0;
        }
        memcpy(ip, s, iplen);
        ip[iplen] = '\0';
        int ok = valid_ipv6_shape(ip);
        free(ip);
        return ok;
    }
    if (mask > 32) {
        return 0;
    }
    /* ipv4CIDRRE: ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ */
    size_t plen = strlen(prefix);
    if (plen == 0 || plen > 2) {
        return 0;
    }
    if (plen == 2 && prefix[0] != '1' && prefix[0] != '2' && prefix[0] != '3') {
        return 0;
    }
    if (iplen < 7) {
        return 0;
    }
    /* octet segment counts must be exactly 4, each 1-3 digits */
    const char *p = s;
    int segs = 0;
    while (p < slash) {
        const char *st = p;
        while (p < slash && *p != '.') {
            if (*p < '0' || *p > '9') {
                return 0;
            }
            p++;
        }
        size_t l = (size_t)(p - st);
        if (l < 1 || l > 3) {
            return 0;
        }
        segs++;
        if (p < slash) {
            p++; /* dot */
        }
    }
    if (segs != 4) {
        return 0;
    }
    char *ip = malloc(iplen + 1);
    if (ip == NULL) {
        return 0;
    }
    memcpy(ip, s, iplen);
    ip[iplen] = '\0';
    int ok = valid_ipv4_octets(ip);
    free(ip);
    return ok;
}

static int valid_cidr_list_json(const char *raw) {
    char *trimmed = trim_dup(raw);
    if (trimmed == NULL || trimmed[0] != '[') {
        free(trimmed);
        return 0;
    }
    cJSON *root = cJSON_ParseWithOpts(trimmed, NULL, 1);
    free(trimmed);
    if (root == NULL || !cJSON_IsArray(root)) {
        cJSON_Delete(root);
        return 0;
    }
    size_t n = json_size(root);
    if (n == 0 || n > MAX_CIDR_LIST) {
        cJSON_Delete(root);
        return 0;
    }
    for (cJSON *e = root->child; e; e = e->next) {
        if (!cJSON_IsString(e) || !valid_cidr_string(e->valuestring)) {
            cJSON_Delete(root);
            return 0;
        }
    }
    cJSON_Delete(root);
    return 1;
}

static int is_recognized_constraint(const char *identity, size_t len) {
    static const char *known[] = {
        "varwof/constraint-v1:max_rows",
        "varwof/constraint-v1:time",
        "varwof/constraint-v1:network",
    };
    for (size_t i = 0; i < 3; i++) {
        if (strlen(known[i]) == len && memcmp(known[i], identity, len) == 0) {
            return 1;
        }
    }
    return 0;
}

int clc_validate_constraint(const char *c, char *reason, size_t rn) {
    if (c == NULL) {
        set_reason(reason, rn, "unknown_constraint");
        return CLC_E_UNKNOWN_CONSTRAINT;
    }
    const char *type = NULL;
    size_t tlen = 0;
    const char *value = NULL;
    const char *vend = NULL;
    long ilen = constraint_scheme_type(c, &type, &tlen, &value, &vend);
    if (ilen < 0) {
        /* The identity is (scheme,type): if that much is recognized but the
         * value is missing or unusable, §8.1 says invalid_constraint, not
         * unknown_constraint (register/semantics ValidateConstraint). */
        const char *colon = strchr(c, ':');
        const char *second = colon != NULL ? strchr(colon + 1, ':') : NULL;
        size_t idlen = second != NULL ? (size_t)(second - c) : strlen(c);
        if (is_recognized_constraint(c, idlen)) {
            set_reason_d(reason, rn, "invalid_constraint", c);
            return CLC_E_INVALID_CONSTRAINT;
        }
        set_reason(reason, rn, "unknown_constraint");
        return CLC_E_UNKNOWN_CONSTRAINT;
    }
    if (!is_recognized_constraint(c, (size_t)ilen - 1)) {
        set_reason(reason, rn, "unknown_constraint");
        return CLC_E_UNKNOWN_CONSTRAINT;
    }
    size_t vlen = (size_t)(vend - value);
    if (tlen == (size_t)strlen("max_rows") &&
        memcmp(type, "max_rows", tlen) == 0) {
        if (vlen == 0 || memchr(value, ':', vlen) != NULL) {
            set_reason_d(reason, rn, "invalid_constraint", c);
            return CLC_E_INVALID_CONSTRAINT;
        }
        char *val = malloc(vlen + 1);
        if (val == NULL) {
            return CLC_E_BAD_CONTENT;
        }
        memcpy(val, value, vlen);
        val[vlen] = '\0';
        int ok = is_strict_json_integer(val);
        if (ok && exceeds_ijson_integer_bound(val, strlen(val))) {
            ok = 0;
        }
        free(val);
        if (!ok) {
            set_reason_d(reason, rn, "invalid_constraint", c);
            return CLC_E_INVALID_CONSTRAINT;
        }
    } else if (tlen == (size_t)strlen("time") &&
               memcmp(type, "time", tlen) == 0) {
        if (vlen < 7 || memcmp(value, "window:", 7) != 0 ||
            !valid_time_window_json(value + 7)) {
            set_reason_d(reason, rn, "invalid_constraint", c);
            return CLC_E_INVALID_CONSTRAINT;
        }
    } else if (tlen == (size_t)strlen("network") &&
               memcmp(type, "network", tlen) == 0) {
        if (vlen < 5 || memcmp(value, "cidr:", 5) != 0 ||
            !valid_cidr_list_json(value + 5)) {
            set_reason_d(reason, rn, "invalid_constraint", c);
            return CLC_E_INVALID_CONSTRAINT;
        }
    }
    (void)vlen;
    return CLC_OK;
}

static int core_evaluates_constraint(const char *c) {
    if (c == NULL) {
        return 0;
    }
    const char *type = NULL;
    size_t tlen = 0;
    const char *value = NULL, *vend = NULL;
    long ilen = constraint_scheme_type(c, &type, &tlen, &value, &vend);
    (void)value;
    (void)vend;
    if (ilen < 0 || !is_recognized_constraint(c, (size_t)ilen - 1)) {
        return 0;
    }
    return tlen == (size_t)strlen("max_rows") &&
           memcmp(type, "max_rows", tlen) == 0;
}

int clc_check_constraint(const char *c, const clc_operation_t *op,
                         char *reason, size_t rn) {
    if (c == NULL || op == NULL) {
        set_reason(reason, rn, "bad_content");
        return CLC_E_BAD_CONTENT;
    }
    const char *type = NULL;
    size_t tlen = 0;
    const char *value = NULL, *vend = NULL;
    long ilen = constraint_scheme_type(c, &type, &tlen, &value, &vend);
    if (ilen < 0) {
        return CLC_OK; /* fewer than 3 parts: nothing to check */
    }
    if (!is_recognized_constraint(c, (size_t)ilen - 1)) {
        return CLC_OK;
    }
    if (!(tlen == (size_t)strlen("max_rows") &&
          memcmp(type, "max_rows", tlen) == 0)) {
        return CLC_OK;
    }
    size_t vlen = (size_t)(vend - value);
    if (vlen == 0 || memchr(value, ':', vlen) != NULL) {
        return CLC_OK; /* defensive no-op: grammar is authoritative */
    }
    char *val = malloc(vlen + 1);
    if (val == NULL) {
        return CLC_E_BAD_CONTENT;
    }
    memcpy(val, value, vlen);
    val[vlen] = '\0';
    if (!is_strict_json_integer(val)) {
        free(val);
        return CLC_OK;
    }
    long max_val = strtol(val, NULL, 10);
    free(val);
    const cJSON *rows = op->params ? json_get(op->params, "max_rows") : NULL;
    const char *violated = "max_rows:violated";
    if (rows == NULL || !cJSON_IsNumber(rows)) {
        set_reason(reason, rn, violated);
        return CLC_E_CONSTRAINT_VIOLATED;
    }
    double r = rows->valuedouble;
    if (!isfinite(r) || r != trunc(r) || r < 0) {
        set_reason(reason, rn, violated);
        return CLC_E_CONSTRAINT_VIOLATED;
    }
    if (r > (double)max_val) {
        set_reason(reason, rn, violated);
        return CLC_E_CONSTRAINT_VIOLATED;
    }
    return CLC_OK;
}

/* ── decisions (§8, §9.3) ─────────────────────────────────────────────── */

static clc_decision_t *decision_new(void) {
    clc_decision_t *d = calloc(1, sizeof(clc_decision_t));
    return d;
}

clc_decision_t *clc_decision_alloc(void) {
    return decision_new();
}

void clc_decision_free(clc_decision_t *d) {
    if (d == NULL) {
        return;
    }
    free(d->reason);
    if (d->unresolved != NULL) {
        for (size_t i = 0; i < d->nunresolved; i++) {
            free(d->unresolved[i]);
        }
    }
    free(d->unresolved);
    free(d);
}

static clc_decision_t *decision_deny(const char *reason) {
    clc_decision_t *d = decision_new();
    if (d == NULL) {
        return NULL;
    }
    d->verdict = CLC_VERDICT_DENY;
    d->reason = xstrdup(reason ? reason : "");
    return d;
}

static clc_decision_t *decision_allow(void) {
    clc_decision_t *d = decision_new();
    if (d == NULL) {
        return NULL;
    }
    d->verdict = CLC_VERDICT_ALLOW;
    return d;
}

static clc_decision_t *decision_allow_ur(const strlist *residual) {
    clc_decision_t *d = decision_new();
    if (d == NULL) {
        return NULL;
    }
    d->verdict = CLC_VERDICT_ALLOW_UNRESOLVED;
    d->nunresolved = residual->n;
    if (residual->n > 0) {
        d->unresolved = malloc(residual->n * sizeof(char *));
        if (d->unresolved == NULL) {
            free(d);
            return NULL;
        }
        for (size_t i = 0; i < residual->n; i++) {
            d->unresolved[i] = xstrdup(residual->items[i]);
        }
    }
    return d;
}

static clc_decision_t *decision_copy(const clc_decision_t *src) {
    clc_decision_t *d = decision_new();
    if (d == NULL) {
        return NULL;
    }
    d->verdict = src->verdict;
    d->reason = xstrdup(src->reason ? src->reason : "");
    if (src->nunresolved > 0) {
        d->unresolved = malloc(src->nunresolved * sizeof(char *));
        if (d->unresolved == NULL) {
            clc_decision_free(d);
            return NULL;
        }
        d->nunresolved = src->nunresolved;
        for (size_t i = 0; i < src->nunresolved; i++) {
            d->unresolved[i] = xstrdup(src->unresolved[i]);
        }
    }
    return d;
}

static int is_params_level_reason(const char *reason) {
    static const char *prefixes[] = {
        "params_missing", "undeclared_param", "params_exceed_grant",
        "empty_bound_denies_class", "not_in_enum", "invalid_params_null",
        "invalid_params_duplicate_key", "invalid_params_number",
        "invalid_params_size", "unsupported_language_revision",
        "params_cardinality", "params_out_of_range", "params_not_multiple",
        "invalid_params_binding",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(reason, prefixes[i], strlen(prefixes[i])) == 0) {
            return 1;
        }
    }
    return 0;
}

clc_decision_t *clc_authorize_set(const clc_grant_t *grants, size_t n,
                                  const clc_operation_t *op) {
    int absent = 1;
    for (size_t i = 0; i < n; i++) {
        if (grants[i].id != NULL && grants[i].id[0] != '\0') {
            absent = 0;
            break;
        }
    }
    if (absent) {
        return decision_deny("capability_not_authorized");
    }
    if (op->id == NULL || op->id[0] == '\0') {
        return decision_deny("missing_capability_id");
    }
    char reason[256] = {0};
    int rc = clc_validate_capability_id(op->id);
    if (rc != CLC_OK) {
        return decision_deny(clc_reason_string(rc));
    }
    if (op->params != NULL) {
        rc = clc_validate_operation_params(op->params, reason, sizeof reason);
        if (rc != CLC_OK) {
            return decision_deny(reason[0] ? reason : clc_reason_string(rc));
        }
    }
    char *allow_reason_first = NULL;
    strlist unresolved = {0};
    int any_allowed = 0;
    for (size_t i = 0; i < n; i++) {
        const clc_grant_t *g = &grants[i];
        if (g->id == NULL || g->id[0] == '\0') {
            continue;
        }
        reason[0] = '\0';
        rc = entail_impl(g, op, reason, sizeof reason);
        if (rc != CLC_OK) {
            if (allow_reason_first == NULL &&
                is_params_level_reason(reason[0] ? reason
                                                 : clc_reason_string(rc))) {
                allow_reason_first = xstrdup(reason[0] ? reason
                                                       : clc_reason_string(rc));
            }
            continue;
        }
        int failed = 0;
        strlist pg = {0};
        for (size_t j = 0; j < g->nconstraints; j++) {
            const char *c = g->constraints[j];
            reason[0] = '\0';
            rc = clc_validate_constraint(c, reason, sizeof reason);
            if (rc != CLC_OK) {
                failed = 1;
                if (allow_reason_first == NULL) {
                    allow_reason_first = xstrdup(reason[0]
                                                     ? reason
                                                     : clc_reason_string(rc));
                }
                break;
            }
            reason[0] = '\0';
            rc = clc_check_constraint(c, op, reason, sizeof reason);
            if (rc != CLC_OK) {
                failed = 1;
                if (allow_reason_first == NULL) {
                    allow_reason_first = xstrdup(
                        reason[0] ? reason : clc_reason_string(rc));
                }
                break;
            }
            if (!core_evaluates_constraint(c)) {
                strlist_push(&pg, c);
            }
        }
        if (failed) {
            strlist_free_strs(&pg);
            continue;
        }
        any_allowed = 1;
        for (size_t j = 0; j < pg.n; j++) {
            strlist_push(&unresolved, pg.items[j]);
        }
        strlist_free_strs(&pg);
    }
    if (!any_allowed) {
        const char *r = allow_reason_first ? allow_reason_first
                                           : "capability_not_authorized";
        clc_decision_t *d = decision_deny(r);
        free(allow_reason_first);
        for (size_t i = 0; i < unresolved.n; i++) {
            free(unresolved.items[i]);
        }
        free(unresolved.items);
        return d;
    }
    free(allow_reason_first);
    unresolved.n = sorted_set_inplace(unresolved.items, unresolved.n);
    clc_decision_t *d;
    if (unresolved.n > 0) {
        d = decision_allow_ur(&unresolved);
    } else {
        d = decision_allow();
    }
    for (size_t i = 0; i < unresolved.n; i++) {
        free(unresolved.items[i]);
    }
    free(unresolved.items);
    return d;
}

clc_decision_t *clc_authorize(const clc_grant_t *effective_grant,
                              const clc_operation_t *op) {
    return clc_authorize_set(effective_grant, 1, op);
}

clc_decision_t *clc_authorize_json_text(const clc_grant_t *grants, size_t n,
                                        const char *op_id,
                                        const char *raw_params) {
    /* §9 (clc-1.20) order: the grant-side pre-check resolves first, then the
     * §6.2 boundary checks on the received text, then step 1's
     * operation-identifier validation. */
    int absent = 1;
    for (size_t i = 0; i < n; i++) {
        if (grants[i].id != NULL && grants[i].id[0] != '\0') {
            absent = 0;
            break;
        }
    }
    if (absent) {
        return decision_deny("capability_not_authorized");
    }
    char reason[256];
    cJSON *params = NULL;
    if (raw_params != NULL && raw_params[0] != '\0') {
        int rc = clc_validate_raw_params(raw_params, reason, sizeof reason);
        if (rc != CLC_OK) {
            return decision_deny(reason[0] ? reason : clc_reason_string(rc));
        }
        params = cJSON_Parse(raw_params);
        if (params == NULL) {
            return decision_deny("invalid_params_number");
        }
    }
    clc_operation_t op;
    clc_operation_init(&op);
    clc_operation_set_id(&op, op_id);
    clc_operation_set_params(&op, params);
    clc_decision_t *d = clc_authorize_set(grants, n, &op);
    clc_operation_clear(&op);
    return d;
}

clc_decision_t *clc_authorize_with_chain(const clc_grant_t *chain, size_t n,
                                         const clc_operation_t *op) {
    if (n == 0) {
        return decision_deny("absent_source");
    }
    char reason[256] = {0};
    for (size_t i = 0; i + 1 < n; i++) {
        int rc = clc_contains(&chain[i], &chain[i + 1], reason, sizeof reason);
        if (rc != CLC_OK) {
            return decision_deny(reason[0] ? reason : clc_reason_string(rc));
        }
    }
    clc_grant_t eff;
    clc_grant_init(&eff);
    int rc = clc_intersect(chain, n, &eff, reason, sizeof reason);
    if (rc != CLC_OK) {
        clc_grant_clear(&eff);
        return decision_deny(reason[0] ? reason : clc_reason_string(rc));
    }
    clc_decision_t *d = clc_authorize_set(&eff, 1, op);
    clc_grant_clear(&eff);
    return d;
}

/* ── §8.5 Resolve ─────────────────────────────────────────────────────── */

static int is_rfc3339_digits(const char *s, size_t off, size_t cnt) {
    for (size_t i = 0; i < cnt; i++) {
        if (s[off + i] < '0' || s[off + i] > '9') {
            return 0;
        }
    }
    return 1;
}

static int days_in_month(int y, int m) {
    static const int d[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m == 2) {
        int leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        return 28 + leap;
    }
    return d[m - 1];
}

/* strict RFC3339 parse (Go time.Parse(time.RFC3339)) → *sod = seconds since
 * midnight UTC.  Returns 0 on success. */
static int parse_rfc3339(const char *s, long long *sod) {
    if (s == NULL) {
        return -1;
    }
    size_t n = strlen(s);
    if (n < 20) {
        return -1;
    }
    int year, mon, day, hour, min, sec;
    if (!is_rfc3339_digits(s, 0, 4) || s[4] != '-' ||
        !is_rfc3339_digits(s, 5, 2) || s[7] != '-' ||
        !is_rfc3339_digits(s, 8, 2) || s[10] != 'T' ||
        !is_rfc3339_digits(s, 11, 2) || s[13] != ':' ||
        !is_rfc3339_digits(s, 14, 2) || s[16] != ':' ||
        !is_rfc3339_digits(s, 17, 2)) {
        return -1;
    }
    year = (s[0] - '0') * 1000 + (s[1] - '0') * 100 + (s[2] - '0') * 10 +
           (s[3] - '0');
    mon = (s[5] - '0') * 10 + (s[6] - '0');
    day = (s[8] - '0') * 10 + (s[9] - '0');
    hour = (s[11] - '0') * 10 + (s[12] - '0');
    min = (s[14] - '0') * 10 + (s[15] - '0');
    sec = (s[17] - '0') * 10 + (s[18] - '0');
    size_t off = 19;
    if (off < n && s[off] == '.') {
        off++;
        if (off >= n || s[off] < '0' || s[off] > '9') {
            return -1;
        }
        while (off < n && s[off] >= '0' && s[off] <= '9') {
            off++;
        }
    }
    if (mon < 1 || mon > 12) {
        return -1;
    }
    if (day < 1 || day > days_in_month(year, mon)) {
        return -1;
    }
    if (hour > 23 || min > 59 || sec > 60) {
        return -1;
    }
    long long offset_min = 0;
    if (off < n && s[off] == 'Z') {
        off++;
    } else if (off < n && (s[off] == '+' || s[off] == '-')) {
        int sign = s[off] == '-' ? -1 : 1;
        if (off + 6 > n || s[off + 3] != ':') {
            return -1;
        }
        int zh = (s[off + 1] - '0') * 10 + (s[off + 2] - '0');
        int zm = (s[off + 4] - '0') * 10 + (s[off + 5] - '0');
        if (zh > 24 || zm > 59) {
            return -1;
        }
        offset_min = sign * (zh * 60 + zm);
        off += 6;
    } else {
        return -1;
    }
    if (off != n) {
        return -1;
    }
    long long wall = (long long)hour * 3600 + min * 60 + sec;
    long long utc = wall - offset_min * 60;
    utc %= 86400;
    if (utc < 0) {
        utc += 86400;
    }
    *sod = utc;
    return 0;
}

static int stricter_status(int cur_rank, const char *candidate) {
    int r = 0; /* unknown */
    if (strcmp(candidate, "violated") == 0) {
        r = 2;
    } else if (strcmp(candidate, "satisfied") == 0) {
        r = 1;
    }
    return r > cur_rank ? r : cur_rank;
}

static int valid_resolution_status(const char *s) {
    return strcmp(s, "satisfied") == 0 || strcmp(s, "violated") == 0 ||
           strcmp(s, "unknown") == 0;
}

static const char *violated_reason(const char *c, char *out, size_t on) {
    const char *p1 = strchr(c, ':');
    if (p1 != NULL) {
        const char *p2 = strchr(p1 + 1, ':');
        if (p2 != NULL && p2 != p1 + 1) {
            size_t tlen = (size_t)(p2 - p1 - 1);
            if (tlen + 10 < on) {
                memcpy(out, p1 + 1, tlen);
                memcpy(out + tlen, ":violated", 10);
                out[tlen + 10] = '\0';
                return out;
            }
        }
    }
    snprintf(out, on, "violated");
    return out;
}

/* evalCoreTimeWindow: ok → (satisfied); only core-recognized time:window. */
static int eval_core_time_window(const char *c, long long now_sod,
                                 int *satisfied) {
    char reason[256];
    if (clc_validate_constraint(c, reason, sizeof reason) != CLC_OK) {
        return 0;
    }
    const char *type = NULL;
    size_t tlen = 0;
    const char *value = NULL, *vend = NULL;
    long ilen = constraint_scheme_type(c, &type, &tlen, &value, &vend);
    if (ilen < 0 ||
        !(tlen == (size_t)strlen("time") &&
          memcmp(type, "time", tlen) == 0)) {
        return 0;
    }
    size_t vlen = (size_t)(vend - value);
    if (vlen < 7 || memcmp(value, "window:", 7) != 0) {
        return 0;
    }
    char *trimmed = trim_dup(value + 7);
    if (trimmed == NULL) {
        return 0;
    }
    cJSON *root = cJSON_ParseWithOpts(trimmed, NULL, 1);
    free(trimmed);
    if (root == NULL || !cJSON_IsArray(root)) {
        cJSON_Delete(root);
        return 0;
    }
    for (cJSON *seg = root->child; seg; seg = seg->next) {
        if (!cJSON_IsObject(seg)) {
            cJSON_Delete(root);
            return 0;
        }
        const cJSON *start = json_get(seg, "start");
        const cJSON *end = json_get(seg, "end");
        if (start == NULL || end == NULL || !cJSON_IsString(start) ||
            !cJSON_IsString(end)) {
            cJSON_Delete(root);
            return 0;
        }
        int ssod = seconds_of_day_str(start->valuestring);
        int esod = seconds_of_day_str(end->valuestring);
        if (strcmp(end->valuestring, "00:00") == 0) {
            esod = 86400;
        }
        if (now_sod >= ssod && now_sod < esod) {
            cJSON_Delete(root);
            *satisfied = 1;
            return 1;
        }
    }
    cJSON_Delete(root);
    *satisfied = 0;
    return 1;
}

clc_decision_t *clc_resolve(const clc_decision_t *d,
                            const clc_resolution_t *res, size_t nr,
                            const char *now_rfc3339_utc) {
    if (d->verdict == CLC_VERDICT_DENY || d->verdict == CLC_VERDICT_ALLOW) {
        return decision_copy(d);
    }
    if (d->verdict != CLC_VERDICT_ALLOW_UNRESOLVED) {
        return decision_deny("invalid_resolution");
    }
    for (size_t i = 0; i < nr; i++) {
        if (res[i].constraint == NULL || res[i].constraint[0] == '\0' ||
            !valid_resolution_status(res[i].status)) {
            return decision_deny("invalid_resolution");
        }
    }
    long long now_sod = 0;
    int have_now = 0;
    if (now_rfc3339_utc != NULL && now_rfc3339_utc[0] != '\0') {
        if (parse_rfc3339(now_rfc3339_utc, &now_sod) != 0) {
            return decision_deny("invalid_timestamp");
        }
        have_now = 1;
    }
    strlist obligations = {0};
    for (size_t i = 0; i < d->nunresolved; i++) {
        strlist_push(&obligations, d->unresolved[i]);
    }
    obligations.n = sorted_set_inplace(obligations.items, obligations.n);
    strlist remainder = {0};
    char vr[64];
    for (size_t i = 0; i < obligations.n; i++) {
        const char *o = obligations.items[i];
        int status = 0; /* 2 violated, 1 satisfied, 0 unknown */
        for (size_t j = 0; j < nr; j++) {
            if (strcmp(res[j].constraint, o) == 0) {
                status = stricter_status(status, res[j].status);
            }
        }
        if (have_now) {
            int sat = 0;
            if (eval_core_time_window(o, now_sod, &sat)) {
                status = stricter_status(status, sat ? "satisfied"
                                                     : "violated");
            }
        }
        if (status == 2) {
            violated_reason(o, vr, sizeof vr);
            clc_decision_t *dv = decision_deny(vr);
            for (size_t k = 0; k < obligations.n; k++) {
                free(obligations.items[k]);
            }
            free(obligations.items);
            for (size_t k = 0; k < remainder.n; k++) {
                free(remainder.items[k]);
            }
            free(remainder.items);
            return dv;
        }
        if (status == 1) {
            continue;
        }
        strlist_push(&remainder, o);
    }
    for (size_t k = 0; k < obligations.n; k++) {
        free(obligations.items[k]);
    }
    free(obligations.items);
    clc_decision_t *dl;
    if (remainder.n == 0) {
        dl = decision_allow();
    } else {
        dl = decision_allow_ur(&remainder);
    }
    for (size_t k = 0; k < remainder.n; k++) {
        free(remainder.items[k]);
    }
    free(remainder.items);
    return dl;
}

/* ── grant / operation lifecycle ──────────────────────────────────────── */

void clc_grant_init(clc_grant_t *g) {
    memset(g, 0, sizeof(*g));
}

void clc_grant_clear(clc_grant_t *g) {
    if (g == NULL) {
        return;
    }
    free(g->id);
    if (g->params) {
        cJSON_Delete(g->params);
    }
    if (g->param_bounds) {
        cJSON_Delete(g->param_bounds);
    }
    for (size_t i = 0; i < g->nconstraints; i++) {
        free(g->constraints[i]);
    }
    free(g->constraints);
    memset(g, 0, sizeof(*g));
}

int clc_grant_set_id(clc_grant_t *g, const char *id) {
    char *n = xstrdup(id);
    if (n == NULL) {
        return -1;
    }
    free(g->id);
    g->id = n;
    return 0;
}

int clc_grant_set_params(clc_grant_t *g, cJSON *params) {
    if (g->params) {
        cJSON_Delete(g->params);
    }
    g->params = params;
    return 0;
}

int clc_grant_set_param_bounds(clc_grant_t *g, cJSON *bounds) {
    if (g->param_bounds) {
        cJSON_Delete(g->param_bounds);
    }
    g->param_bounds = bounds;
    return 0;
}

int clc_grant_add_constraint(clc_grant_t *g, const char *c) {
    char *dc = xstrdup(c);
    if (dc == NULL) {
        return -1;
    }
    char **np = realloc(g->constraints,
                        (g->nconstraints + 1) * sizeof(char *));
    if (np == NULL) {
        free(dc);
        return -1;
    }
    g->constraints = np;
    g->constraints[g->nconstraints++] = dc;
    return 0;
}

void clc_operation_init(clc_operation_t *op) {
    memset(op, 0, sizeof(*op));
}

void clc_operation_clear(clc_operation_t *op) {
    if (op == NULL) {
        return;
    }
    free(op->id);
    if (op->params) {
        cJSON_Delete(op->params);
    }
    memset(op, 0, sizeof(*op));
}

int clc_operation_set_id(clc_operation_t *op, const char *id) {
    char *n = xstrdup(id);
    if (n == NULL) {
        return -1;
    }
    free(op->id);
    op->id = n;
    return 0;
}

int clc_operation_set_params(clc_operation_t *op, cJSON *params) {
    if (op->params) {
        cJSON_Delete(op->params);
    }
    op->params = params;
    return 0;
}

static int grant_copy(const clc_grant_t *src, clc_grant_t *dst) {
    if (dst == NULL || src == NULL) {
        return CLC_E_BAD_CONTENT;
    }
    free(dst->id);
    dst->id = xstrdup(src->id);
    if (dst->id == NULL && src->id != NULL) {
        return CLC_E_BAD_CONTENT;
    }
    if (dst->params) {
        cJSON_Delete(dst->params);
    }
    dst->params = json_deep_copy(src->params);
    if (dst->param_bounds) {
        cJSON_Delete(dst->param_bounds);
    }
    dst->param_bounds = json_deep_copy(src->param_bounds);
    for (size_t i = 0; i < dst->nconstraints; i++) {
        free(dst->constraints[i]);
    }
    free(dst->constraints);
    dst->constraints = NULL;
    dst->nconstraints = 0;
    for (size_t i = 0; i < src->nconstraints; i++) {
        if (clc_grant_add_constraint(dst, src->constraints[i]) != 0) {
            return CLC_E_BAD_CONTENT;
        }
    }
    return CLC_OK;
}
/* ── §6.7 declared parameter domains (rev CLC-1.19) ─────────────────────
 *
 * The declaration is a pre-comparison normalization: `quantity` is rewritten
 * to its number, and the three string-shaped domains (decimal-string,
 * subdomain, path-prefix) are decided here and then neutralized so the
 * ordinary relation does not compare them again by shape.  A domain name the
 * revision does not define fails closed with `unsupported_domain`.
 */

static const clc_domain_entry_t *domain_find(const clc_domain_map_t *dm,
                                             const char *param) {
    if (dm == NULL || param == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < dm->n; i++) {
        if (dm->entries[i].param != NULL &&
            strcmp(dm->entries[i].param, param) == 0) {
            return &dm->entries[i];
        }
    }
    return NULL;
}

static int domain_is_string_shaped(const char *name) {
    return name != NULL &&
           (strcmp(name, "decimal-string") == 0 ||
            strcmp(name, "subdomain") == 0 ||
            strcmp(name, "path-prefix") == 0);
}

/* ---- decimal-string: exact decimal comparison ---- */

#define DOMAIN_MAX_DECIMAL_EXP 10000
#define DOMAIN_MAX_DECIMAL_MANTISSA 10000

typedef struct {
    int sign;                 /* -1, 0, 1 */
    char *digits;             /* significant digits, no leading/trailing zeros */
    size_t nd;
    long long exp10;          /* value = sign * digits * 10^exp10 */
} domain_decimal_t;

static void domain_decimal_free(domain_decimal_t *v) {
    free(v->digits);
    v->digits = NULL;
}

static int domain_parse_decimal(const char *s, domain_decimal_t *out) {
    memset(out, 0, sizeof *out);
    if (s == NULL) {
        return 0;
    }
    size_t i = 0, n = strlen(s);
    int sign = 1;
    if (i < n && (s[i] == '+' || s[i] == '-')) {
        if (s[i] == '-') {
            sign = -1;
        }
        i++;
    }
    size_t mantissa_start = 0;
    size_t int_start = i;
    while (i < n && s[i] >= '0' && s[i] <= '9') {
        i++;
    }
    if (i == int_start) {
        return 0;
    }
    size_t int_end = i;
    size_t frac_start = i, frac_end = i;
    if (i < n && s[i] == '.') {
        i++;
        frac_start = i;
        while (i < n && s[i] >= '0' && s[i] <= '9') {
            i++;
        }
        if (i == frac_start) {
            return 0;
        }
        frac_end = i;
    }
    long long exp = 0;
    if (i < n && (s[i] == 'e' || s[i] == 'E')) {
        size_t mantissa_len = i - mantissa_start;
        if (mantissa_len > DOMAIN_MAX_DECIMAL_MANTISSA) {
            return 0;
        }
        i++;
        int esign = 1;
        if (i < n && (s[i] == '+' || s[i] == '-')) {
            if (s[i] == '-') {
                esign = -1;
            }
            i++;
        }
        size_t estart = i;
        long long e = 0;
        while (i < n && s[i] >= '0' && s[i] <= '9') {
            if (e <= DOMAIN_MAX_DECIMAL_EXP) {
                e = e * 10 + (s[i] - '0');
            }
            i++;
        }
        if (i == estart || e > DOMAIN_MAX_DECIMAL_EXP) {
            return 0;
        }
        exp = esign * e;
    } else if (i - mantissa_start > DOMAIN_MAX_DECIMAL_MANTISSA) {
        return 0;
    }
    if (i != n) {
        return 0;
    }

    size_t total = (int_end - int_start) + (frac_end - frac_start);
    char *digits = (char *)malloc(total + 1);
    if (digits == NULL) {
        return 0;
    }
    size_t nd = 0;
    for (size_t k = int_start; k < int_end; k++) {
        digits[nd++] = s[k];
    }
    for (size_t k = frac_start; k < frac_end; k++) {
        digits[nd++] = s[k];
    }
    long long exp10 = exp - (long long)(frac_end - frac_start);

    size_t lead = 0;
    while (lead < nd && digits[lead] == '0') {
        lead++;
    }
    if (lead == nd) {
        free(digits);
        out->sign = 0;
        out->digits = NULL;
        out->nd = 0;
        out->exp10 = 0;
        return 1;
    }
    memmove(digits, digits + lead, nd - lead);
    nd -= lead;
    while (nd > 0 && digits[nd - 1] == '0') {
        nd--;
        exp10++;
    }
    digits[nd] = '\0';
    out->sign = sign;
    out->digits = digits;
    out->nd = nd;
    out->exp10 = exp10;
    return 1;
}

/* Compare two non-zero magnitudes: -1/0/1. */
static int domain_decimal_cmp_magnitude(const domain_decimal_t *a,
                                        const domain_decimal_t *b) {
    long long ai = (long long)a->nd + a->exp10;
    long long bi = (long long)b->nd + b->exp10;
    if (ai != bi) {
        return ai < bi ? -1 : 1;
    }
    size_t n = a->nd > b->nd ? a->nd : b->nd;
    for (size_t k = 0; k < n; k++) {
        char ca = k < a->nd ? a->digits[k] : '0';
        char cb = k < b->nd ? b->digits[k] : '0';
        if (ca != cb) {
            return ca < cb ? -1 : 1;
        }
    }
    return 0;
}

/* Exact value comparison: -1/0/1; returns 0 on parse failure via *ok. */
static int domain_decimal_compare(const char *a, const char *b, int *ok) {
    domain_decimal_t da, db;
    memset(&da, 0, sizeof da);
    memset(&db, 0, sizeof db);
    *ok = domain_parse_decimal(a, &da) && domain_parse_decimal(b, &db);
    if (!*ok) {
        domain_decimal_free(&da);
        domain_decimal_free(&db);
        return 0;
    }
    int result;
    if (da.sign != db.sign) {
        result = da.sign < db.sign ? -1 : 1;
    } else if (da.sign == 0) {
        result = 0;
    } else {
        int m = domain_decimal_cmp_magnitude(&da, &db);
        result = da.sign > 0 ? m : -m;
    }
    domain_decimal_free(&da);
    domain_decimal_free(&db);
    return result;
}

/* ---- subdomain ---- */

static size_t utf8_decode(const char *s, size_t n, size_t pos, uint32_t *cp) {
    unsigned char c = (unsigned char)s[pos];
    if (c < 0x80) { *cp = c; return 1; }
    size_t need;
    uint32_t v;
    if ((c & 0xE0) == 0xC0) { need = 1; v = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { need = 2; v = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { need = 3; v = c & 0x07; }
    else { *cp = 0xFFFD; return 1; }
    if (pos + need >= n + 0 && pos + need > n - 1) { *cp = 0xFFFD; return 1; }
    for (size_t k = 1; k <= need; k++) {
        unsigned char cc = (unsigned char)s[pos + k];
        if ((cc & 0xC0) != 0x80) { *cp = 0xFFFD; return 1; }
        v = (v << 6) | (cc & 0x3F);
    }
    *cp = v;
    return need + 1;
}

static int unicode_is_space(uint32_t cp) {
    return cp == 0x20 || (cp >= 0x09 && cp <= 0x0D) || cp == 0x85 || cp == 0xA0 ||
           cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200A) || cp == 0x2028 ||
           cp == 0x2029 || cp == 0x202F || cp == 0x205F || cp == 0x3000;
}

static char *domain_normalize_name(const char *s) {
    size_t n = strlen(s);
    size_t len = n;
    if (len > 0 && s[len - 1] == '.') {
        len--;
    }
    char *out = (char *)malloc(len + 1);
    if (out == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
    }
    out[len] = '\0';

    size_t pos = 0;
    while (pos < len) {
        uint32_t cp;
        size_t step = utf8_decode(out, len, pos, &cp);
        if (unicode_is_space(cp)) {
            free(out);
            return NULL;
        }
        pos += step;
    }
    for (size_t i = 0; i < len; i++) {
        if (out[i] == '.' && (i == 0 || i + 1 == len || out[i - 1] == '.')) {
            free(out);
            return NULL;
        }
    }
    if (len == 0) {
        free(out);
        return NULL;
    }
    return out;
}

/* ---- path-prefix ---- */

static char *domain_path_clean(const char *p) {
    size_t n = strlen(p);
    char *out = (char *)malloc(n + 2);
    if (out == NULL) {
        return NULL;
    }
    int rooted = n > 0 && p[0] == '/';
    size_t w = 0;
    if (rooted) {
        out[w++] = '/';
    }
    size_t i = 0;
    while (i < n) {
        while (i < n && p[i] == '/') {
            i++;
        }
        size_t start = i;
        while (i < n && p[i] != '/') {
            i++;
        }
        size_t len = i - start;
        if (len == 0) {
            continue;
        }
        if (len == 1 && p[start] == '.') {
            continue;
        }
        if (len == 2 && p[start] == '.' && p[start + 1] == '.') {
            size_t limit = rooted ? 1 : 0;
            if (w > limit) {
                while (w > limit && out[w - 1] != '/') {
                    w--;
                }
                if (w > limit) {
                    w--;
                }
            } else if (!rooted) {
                if (w > 0) {
                    out[w++] = '/';
                }
                out[w++] = '.';
                out[w++] = '.';
            }
            continue;
        }
        size_t limit = rooted ? 1 : 0;
        if (w > limit) {
            out[w++] = '/';
        }
        memcpy(out + w, p + start, len);
        w += len;
    }
    if (w == 0) {
        out[w++] = '.';
    }
    out[w] = '\0';
    return out;
}

/* ---- public helpers ---- */

int clc_domain_covers(const char *domain, const cJSON *parent,
                      const cJSON *child, char *reason, size_t rn) {
    if (!cJSON_IsString(parent) || !cJSON_IsString(child)) {
        set_reason(reason, rn, "invalid_params_binding");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    const char *p = parent->valuestring;
    const char *c = child->valuestring;
    if (domain != NULL && strcmp(domain, "decimal-string") == 0) {
        int ok = 0;
        int cmp = domain_decimal_compare(p, c, &ok);
        if (!ok) {
            set_reason(reason, rn, "invalid_params_binding");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        if (cmp < 0) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        return CLC_OK;
    }
    if (domain != NULL && strcmp(domain, "subdomain") == 0) {
        char *pp = domain_normalize_name(p);
        char *cc = domain_normalize_name(c);
        int ok = pp != NULL && cc != NULL;
        int covered = 0;
        if (ok) {
            size_t lp = strlen(pp), lc = strlen(cc);
            covered = strcmp(cc, pp) == 0 ||
                      (lc > lp && cc[lc - lp - 1] == '.' &&
                       memcmp(cc + lc - lp, pp, lp) == 0);
        }
        free(pp);
        free(cc);
        if (!ok) {
            set_reason(reason, rn, "invalid_params_binding");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        if (!covered) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        return CLC_OK;
    }
    if (domain != NULL && strcmp(domain, "path-prefix") == 0) {
        if (p[0] != '/' || c[0] != '/') {
            set_reason(reason, rn, "invalid_params_binding");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        char *pc = domain_path_clean(p);
        char *cc = domain_path_clean(c);
        int clean = pc != NULL && cc != NULL &&
                    strcmp(pc, p) == 0 && strcmp(cc, c) == 0;
        int covered = 0;
        if (clean) {
            size_t lp = strlen(p);
            if (strcmp(c, p) == 0) {
                covered = 1;
            } else {
                size_t prefix = lp;
                while (prefix > 0 && p[prefix - 1] == '/') {
                    prefix--;
                }
                covered = strncmp(c, p, prefix) == 0 && c[prefix] == '/';
            }
        }
        free(pc);
        free(cc);
        if (!clean) {
            set_reason(reason, rn, "invalid_params_binding");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        if (!covered) {
            set_reason(reason, rn, "params_exceed_grant");
            return CLC_E_PARAMS_EXCEED_GRANT;
        }
        return CLC_OK;
    }
    set_reason(reason, rn, "unsupported_domain");
    return CLC_E_INVALID_PARAMS_BINDING;
}

static void domain_neutralize(cJSON *params, const char *name) {
    if (params == NULL) {
        return;
    }
    cJSON_ReplaceItemInObjectCaseSensitive(params, name,
                                          cJSON_CreateString("domain-covered"));
}

static int domain_quantity_number(const cJSON *v, const char *unit,
                                  double *out, char *reason, size_t rn) {
    if (!cJSON_IsObject(v)) {
        set_reason(reason, rn, "invalid_params_binding");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    const cJSON *value = json_get(v, "value");
    const cJSON *u = json_get(v, "unit");
    if (!cJSON_IsNumber(value) || !cJSON_IsString(u) || u->valuestring[0] == '\0') {
        set_reason(reason, rn, "invalid_params_binding");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    if (unit != NULL && strcmp(u->valuestring, unit) != 0) {
        set_reason(reason, rn, "unit_mismatch");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    int scale = 0;
    const cJSON *scaleValue = json_get(v, "scale");
    if (scaleValue != NULL) {
        if (!cJSON_IsNumber(scaleValue) ||
            scaleValue->valuedouble != trunc(scaleValue->valuedouble)) {
            set_reason(reason, rn, "invalid_params_binding");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        scale = (int)scaleValue->valuedouble;
    }
    *out = value->valuedouble * pow(10.0, -(double)scale);
    return CLC_OK;
}

int clc_normalize_for_domains(cJSON *params, const clc_domain_map_t *dm,
                              char *reason, size_t rn) {
    if (dm == NULL || dm->n == 0 || params == NULL) {
        return CLC_OK;
    }
    for (cJSON *item = params->child; item; ) {
        cJSON *next = item->next;
        const clc_domain_entry_t *entry = domain_find(dm, item->string);
        if (entry == NULL) {
            continue;
        }
        const char *name = entry->spec.name;
        if (name == NULL) {
            set_reason(reason, rn, "unsupported_domain");
            return CLC_E_INVALID_PARAMS_BINDING;
        }
        if (strcmp(name, "bound") == 0 || strcmp(name, "enum") == 0 ||
            strcmp(name, "exact") == 0 || domain_is_string_shaped(name)) {
            item = next;
            continue;
        }
        if (strcmp(name, "quantity") == 0) {
            double number = 0;
            int rc = domain_quantity_number(item, entry->spec.unit, &number,
                                            reason, rn);
            if (rc != CLC_OK) {
                return rc;
            }
            cJSON *replacement = cJSON_CreateNumber(number);
            cJSON_ReplaceItemInObjectCaseSensitive(params, item->string, replacement);
            item = next;
            continue;
        }
        set_reason(reason, rn, "unsupported_domain");
        return CLC_E_INVALID_PARAMS_BINDING;
    }
    return CLC_OK;
}

static int domain_declared_bound_conflict(const clc_grant_t *g,
                                          const clc_domain_map_t *dm) {
    if (g->param_bounds == NULL || dm == NULL) {
        return 0;
    }
    for (const cJSON *c = g->param_bounds->child; c; c = c->next) {
        if (domain_find(dm, c->string) != NULL) {
            return 1;
        }
    }
    return 0;
}

int clc_entails_with_domains(const clc_grant_t *g, const clc_operation_t *op,
                             const clc_domain_map_t *dm,
                             char *reason, size_t rn) {
    if (dm == NULL || dm->n == 0) {
        return clc_entails(g, op, reason, rn);
    }
    cJSON *gp = g->params ? json_deep_copy(g->params) : NULL;
    cJSON *opp = op->params ? json_deep_copy(op->params) : NULL;
    int rc = CLC_OK;
    int result = 0; /* same 0/1 convention as clc_entails */
    for (size_t i = 0; i < dm->n; i++) {
        const char *name = dm->entries[i].param;
        const char *domain = dm->entries[i].spec.name;
        if (!domain_is_string_shaped(domain)) {
            continue;
        }
        const cJSON *gv = json_get(gp, name);
        const cJSON *ov = json_get(opp, name);
        if (gv == NULL || ov == NULL) {
            continue;
        }
        rc = clc_domain_covers(domain, gv, ov, reason, rn);
        if (rc != CLC_OK) {
            goto done;
        }
        domain_neutralize(gp, name);
        domain_neutralize(opp, name);
    }
    rc = clc_normalize_for_domains(gp, dm, reason, rn);
    if (rc != CLC_OK) {
        goto done;
    }
    rc = clc_normalize_for_domains(opp, dm, reason, rn);
    if (rc != CLC_OK) {
        goto done;
    }
    {
        clc_grant_t g2 = *g;
        clc_operation_t o2 = *op;
        g2.params = gp;
        o2.params = opp;
        result = clc_entails(&g2, &o2, reason, rn);
    }
done:
    cJSON_Delete(gp);
    cJSON_Delete(opp);
    return result;
}

int clc_contains_with_domains(const clc_grant_t *parent,
                              const clc_grant_t *child,
                              const clc_domain_map_t *parent_dom,
                              const clc_domain_map_t *child_dom,
                              char *reason, size_t rn) {
    if (domain_declared_bound_conflict(parent, parent_dom) ||
        domain_declared_bound_conflict(child, child_dom)) {
        set_reason(reason, rn, "params_not_narrower");
        return CLC_E_PARAMS_NOT_NARROWER;
    }
    cJSON *pp = parent->params ? json_deep_copy(parent->params) : NULL;
    cJSON *cp = child->params ? json_deep_copy(child->params) : NULL;
    int rc = CLC_OK;
    if (parent_dom != NULL) {
        for (size_t i = 0; i < parent_dom->n; i++) {
            const char *name = parent_dom->entries[i].param;
            const char *domain = parent_dom->entries[i].spec.name;
            const clc_domain_entry_t *childEntry = domain_find(child_dom, name);
            if (childEntry == NULL) {
                continue;
            }
            if (childEntry->spec.name == NULL || domain == NULL ||
                strcmp(childEntry->spec.name, domain) != 0) {
                rc = CLC_E_PARAMS_NOT_NARROWER;
                set_reason(reason, rn, "params_not_narrower");
                goto done;
            }
            if (!domain_is_string_shaped(domain)) {
                continue;
            }
            const cJSON *pv = json_get(pp, name);
            const cJSON *cv = json_get(cp, name);
            if (pv == NULL || cv == NULL) {
                continue;
            }
            if (clc_domain_covers(domain, pv, cv, reason, rn) != CLC_OK) {
                rc = CLC_E_PARAMS_NOT_NARROWER;
                set_reason(reason, rn, "params_not_narrower");
                goto done;
            }
            domain_neutralize(pp, name);
            domain_neutralize(cp, name);
        }
    }
    rc = clc_normalize_for_domains(pp, parent_dom, reason, rn);
    if (rc != CLC_OK) {
        rc = CLC_E_PARAMS_NOT_NARROWER;
        set_reason(reason, rn, "params_not_narrower");
        goto done;
    }
    rc = clc_normalize_for_domains(cp, child_dom, reason, rn);
    if (rc != CLC_OK) {
        rc = CLC_E_PARAMS_NOT_NARROWER;
        set_reason(reason, rn, "params_not_narrower");
        goto done;
    }
    {
        clc_grant_t p2 = *parent;
        clc_grant_t c2 = *child;
        p2.params = pp;
        c2.params = cp;
        rc = clc_contains(&p2, &c2, reason, rn);
    }
done:
    cJSON_Delete(pp);
    cJSON_Delete(cp);
    return rc;
}

clc_decision_t *clc_authorize_set_with_domains(const clc_grant_t *grants,
                                               size_t n,
                                               const clc_operation_t *op,
                                               const clc_domain_map_t *dm) {
    if (dm == NULL || dm->n == 0) {
        return clc_authorize_set(grants, n, op);
    }
    cJSON *op_params = op->params ? json_deep_copy(op->params) : NULL;
    clc_grant_t *norm = (clc_grant_t *)calloc(n == 0 ? 1 : n, sizeof(clc_grant_t));
    if (norm == NULL) {
        cJSON_Delete(op_params);
        return decision_deny("bad_content");
    }
    size_t nn = 0;
    char reason[256] = {0};
    clc_decision_t *failure = NULL;

    for (size_t i = 0; i < n; i++) {
        if (domain_declared_bound_conflict(&grants[i], dm)) {
            failure = decision_deny("invalid_params_binding");
            goto done;
        }
        cJSON *gp = grants[i].params ? json_deep_copy(grants[i].params) : NULL;
        int usable = 1;
        for (size_t k = 0; k < dm->n; k++) {
            const char *name = dm->entries[k].param;
            const char *domain = dm->entries[k].spec.name;
            if (!domain_is_string_shaped(domain)) {
                continue;
            }
            const cJSON *gv = json_get(gp, name);
            const cJSON *ov = json_get(op_params, name);
            if (gv == NULL || ov == NULL) {
                continue;
            }
            int rc = clc_domain_covers(domain, gv, ov, reason, sizeof reason);
            if (rc != CLC_OK) {
                if (strcmp(reason, "invalid_params_binding") == 0) {
                    cJSON_Delete(gp);
                    failure = decision_deny(reason);
                    goto done;
                }
                usable = 0;
                break;
            }
            domain_neutralize(gp, name);
            domain_neutralize(op_params, name);
        }
        if (!usable) {
            cJSON_Delete(gp);
            continue;
        }
        if (clc_normalize_for_domains(gp, dm, reason, sizeof reason) != CLC_OK) {
            cJSON_Delete(gp);
            failure = decision_deny(reason);
            goto done;
        }
        norm[nn] = grants[i];
        norm[nn].params = gp;
        nn++;
    }
    if (nn == 0 && n > 0) {
        failure = decision_deny("params_exceed_grant");
        goto done;
    }
    if (clc_normalize_for_domains(op_params, dm, reason, sizeof reason) != CLC_OK) {
        failure = decision_deny(reason);
        goto done;
    }
    {
        clc_operation_t op2 = *op;
        op2.params = op_params;
        failure = clc_authorize_set(norm, nn, &op2);
    }
done:
    for (size_t i = 0; i < nn; i++) {
        cJSON_Delete(norm[i].params);
    }
    free(norm);
    cJSON_Delete(op_params);
    return failure;
}
