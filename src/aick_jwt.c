/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * aick_jwt.c — AIC-JWT bearer verification (JWS/JWT claims, PA, constraints,
 * delegation depth, capability matching, plugin registry, status, JWKS).
 * Public AIC-JWT SDK surface; see aick.h.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aick.h"

/* ── AIC-JWT bearer verification (needs libcrypto) ─────────────────────── */

#if defined(AICK_HAVE_OPENSSL)
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <time.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include "aick_jwk.h"

static char *aick_xstrdup(const char *s) {
    if (s == NULL) {
        s = "";
    }
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (d == NULL) {
        return NULL;
    }
    memcpy(d, s, n + 1);
    return d;
}

/* set_reason: write only on failure (CLC convention: reason stale until set). */
static void set_reason(char *reason, size_t rn, const char *msg) {
    if (reason == NULL || rn == 0) {
        return;
    }
    snprintf(reason, rn, "%s", msg != NULL ? msg : "");
}

static char *aick_xstrndup(const char *s, size_t n) {
    char *d = malloc(n + 1);
    if (d == NULL) {
        return NULL;
    }
    memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

static int b64u_lut(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '-') {
        return 62;
    }
    if (c == '_') {
        return 63;
    }
    return -1;
}

int aick_b64u_decode(const char *s, size_t n, unsigned char **out,
                     size_t *olen) {
    *out = NULL;
    *olen = 0;
    /* Unpadded base64url length mod 4 == 1 is not a valid encoding. */
    if (s == NULL || n % 4 == 1)
        return -1;
    unsigned char *buf = malloc((n / 4 + 1) * 3 + 2);
    if (buf == NULL) {
        return -1;
    }
    size_t w = 0;
    uint64_t acc = 0;
    size_t bits = 0;
    for (size_t i = 0; i < n; i++) {
        int v = b64u_lut((unsigned char)s[i]);
        if (v < 0) {
            free(buf);
            return -1;
        }
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            buf[w++] = (unsigned char)((acc >> bits) & 0xff);
        }
    }
    /* Reject non-zero trailing padding bits (non-canonical base64url). */
    if (bits > 0 && (acc & ((1ULL << bits) - 1)) != 0) {
        free(buf);
        return -1;
    }
    buf[w] = '\0';
    *out = buf;
    *olen = w;
    return 0;
}

int aick_jws_split(const char *token, aick_jws_t *j) {
    memset(j, 0, sizeof *j);
    const char *dot1 = strchr(token, '.');
    const char *dot2 = dot1 != NULL ? strchr(dot1 + 1, '.') : NULL;
    if (dot1 == NULL || dot2 == NULL || dot1 == token) {
        return -1;
    }
    j->hdr_b64 = aick_xstrndup(token, (size_t)(dot1 - token));
    j->pay_b64 = aick_xstrndup(dot1 + 1, (size_t)(dot2 - dot1 - 1));
    if (j->hdr_b64 == NULL || j->pay_b64 == NULL) {
        aick_jws_clear(j);
        return -1;
    }
    if (dot2[1] != '\0') {
        size_t slen = strlen(dot2 + 1);
        unsigned char *sig = NULL;
        size_t siglen = 0;
        if (aick_b64u_decode(dot2 + 1, slen, &sig, &siglen) != 0) {
            aick_jws_clear(j);
            return -1;
        }
        j->sig = sig;
        j->siglen = siglen;
        j->has_sig = 1;
    }
    return 0;
}

void aick_jws_clear(aick_jws_t *j) {
    free(j->hdr_b64);
    free(j->pay_b64);
    free(j->sig);
    memset(j, 0, sizeof *j);
}

static int alg_allowed(const char *alg) {
    static const char *const allowed[] = {"ES256", "ES384", "ES512",
                                          "RS256", "RS384", "RS512",
                                          "PS256", "PS384", "PS512",
                                          "EdDSA", "Ed25519",
                                          "ML-DSA-44", "ML-DSA-65",
                                          "ML-DSA-87"};
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++) {
        if (strcmp(alg, allowed[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int alg_impl(const char *alg) {
    static const char *const impl[] = {"ES256", "RS256", "PS256", "PS384",
                                       "PS512", "EdDSA", "Ed25519",
                                       "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
    for (size_t i = 0; i < sizeof impl / sizeof impl[0]; i++) {
        if (strcmp(alg, impl[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static size_t mldsa_jws_sig_len(const char *alg) {
    if (strcmp(alg, "ML-DSA-44") == 0)
        return 2420;
    if (strcmp(alg, "ML-DSA-65") == 0)
        return 3309;
    if (strcmp(alg, "ML-DSA-87") == 0)
        return 4627;
    return 0;
}

/* ECDSA raw r||s (JWS) → DER (OpenSSL). Returns malloc'd DER. */
static unsigned char *ecdsa_raw_to_der(const unsigned char *raw, size_t n,
                                       size_t half, size_t *derlen) {
    BIGNUM *r = NULL;
    BIGNUM *s = NULL;
    ECDSA_SIG *sig = NULL;
    unsigned char *der = NULL;
    *derlen = 0;
    if (half == 0 || n < half) {
        return NULL;
    }
    r = BN_bin2bn(raw, (int)half, NULL);
    s = BN_bin2bn(raw + half, (int)(n - half), NULL);
    if (r == NULL || s == NULL) {
        BN_free(r);
        BN_free(s);
        return NULL;
    }
    sig = ECDSA_SIG_new();
    if (sig == NULL || ECDSA_SIG_set0(sig, r, s) != 1) {
        /* set0 takes ownership on success only; on failure we must free */
        if (sig != NULL) {
            ECDSA_SIG_free(sig); /* r,s freed iff set0 succeeded */
        }
        BN_free(r);
        BN_free(s);
        return NULL;
    }
    /* from here sig owns r and s */
    int len = i2d_ECDSA_SIG(sig, &der);
    ECDSA_SIG_free(sig);
    if (len <= 0) {
        free(der);
        return NULL;
    }
    *derlen = (size_t)len;
    return der;
}

int aick_jws_verify(const aick_jws_t *j, const char *alg, EVP_PKEY *pubkey,
                    char *reason, size_t rn) {
    if (alg == NULL || alg[0] == '\0') {
        set_reason(reason, rn, "no alg in header");
        return 0;
    }
    if (!alg_allowed(alg)) {
        char msg[96];
        snprintf(msg, sizeof msg,
                 "algorithm \"%s\" not in AIC-JWT allowlist", alg);
        set_reason(reason, rn, msg);
        return 0;
    }
    if (!alg_impl(alg)) {
        char msg[96];
        snprintf(msg, sizeof msg,
                 "algorithm \"%s\" recognized but not implemented", alg);
        set_reason(reason, rn, msg);
        return 0;
    }
    if (j == NULL || !j->has_sig || j->hdr_b64 == NULL || j->pay_b64 == NULL) {
        set_reason(reason, rn, "malformed JWS compact serialization");
        return 0;
    }
    size_t hl = strlen(j->hdr_b64), pl = strlen(j->pay_b64);
    char *input = malloc(hl + 1 + pl + 1);
    if (input == NULL) {
        set_reason(reason, rn, "out of memory");
        return 0;
    }
    memcpy(input, j->hdr_b64, hl);
    input[hl] = '.';
    memcpy(input + hl + 1, j->pay_b64, pl);
    input[hl + 1 + pl] = '\0';

    if (pubkey == NULL) {
        set_reason(reason, rn, "missing verification key");
        free(input);
        return 0;
    }
    const EVP_MD *md = NULL;
    int type = EVP_PKEY_get_base_id(pubkey);
    const unsigned char *tosig = j->sig;
    size_t tosiglen = j->siglen;
    unsigned char *der = NULL;

    if (strcmp(alg, "ES256") == 0) {
        if (type != EVP_PKEY_EC) {
            set_reason(reason, rn, "ES256 requires an EC key");
            free(input);
            return 0;
        }
        {
            char gname[64] = {0};
            size_t glen = 0;
            if (EVP_PKEY_get_utf8_string_param(pubkey,
                    OSSL_PKEY_PARAM_GROUP_NAME, gname, sizeof gname,
                    &glen) != 1 ||
                (strcmp(gname, "prime256v1") != 0 &&
                 strcmp(gname, "P-256") != 0 &&
                 strcmp(gname, "secp256r1") != 0)) {
                set_reason(reason, rn, "ES256 requires a P-256 key");
                free(input);
                return 0;
            }
        }
        if (j->siglen != 64) {
            set_reason(reason, rn, "ES256 signature length mismatch");
            free(input);
            return 0;
        }
        size_t derlen = 0;
        der = ecdsa_raw_to_der(j->sig, j->siglen, 32, &derlen);
        if (der == NULL) {
            set_reason(reason, rn, "ES256 signature conversion failed");
            free(input);
            return 0;
        }
        tosig = der;
        tosiglen = derlen;
        md = EVP_sha256();
    } else if (strcmp(alg, "RS256") == 0 ||
               strcmp(alg, "PS256") == 0 ||
               strcmp(alg, "PS384") == 0 ||
               strcmp(alg, "PS512") == 0) {
        if (!EVP_PKEY_is_a(pubkey, "RSA") &&
            !EVP_PKEY_is_a(pubkey, "RSA-PSS")) {
            set_reason(reason, rn, "RSA JWS algorithm requires an RSA key");
            free(input);
            return 0;
        }
        if (strcmp(alg, "RS256") == 0 || strcmp(alg, "PS256") == 0)
            md = EVP_sha256();
        else if (strcmp(alg, "PS384") == 0)
            md = EVP_sha384();
        else
            md = EVP_sha512();
    } else if (strcmp(alg, "EdDSA") == 0 || strcmp(alg, "Ed25519") == 0) {
        if (type != EVP_PKEY_ED25519) {
            set_reason(reason, rn, "Ed25519 requires an Ed25519 key");
            free(input);
            return 0;
        }
    } else if (mldsa_jws_sig_len(alg) != 0) {
        size_t want = mldsa_jws_sig_len(alg);
        if (!EVP_PKEY_is_a(pubkey, alg)) {
            char msg[96];
            snprintf(msg, sizeof msg, "%s requires an %s key", alg, alg);
            set_reason(reason, rn, msg);
            free(input);
            return 0;
        }
        if (j->siglen != want) {
            char msg[96];
            snprintf(msg, sizeof msg, "%s signature length mismatch", alg);
            set_reason(reason, rn, msg);
            free(input);
            return 0;
        }
    } else {
        set_reason(reason, rn, "algorithm not supported");
        free(input);
        return 0;
    }

    int ok = 0;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (mctx == NULL) {
        set_reason(reason, rn, "out of memory");
        free(der);
        free(input);
        return 0;
    }
    int rinit = EVP_DigestVerifyInit(mctx, NULL, md, NULL, pubkey);
    if (rinit == 1) {
        if (strncmp(alg, "PS", 2) == 0) {
            /* EVP_DigestVerify defaults to PKCS#1 v1.5 padding; RSA-PSS
             * signatures need PSS padding with salt length == digest length
             * (matching Go's verifier). */
            EVP_PKEY_CTX *pctx = EVP_MD_CTX_get_pkey_ctx(mctx);
            if (pctx == NULL ||
                EVP_PKEY_CTX_set_rsa_padding(pctx,
                        RSA_PKCS1_PSS_PADDING) != 1 ||
                EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,
                        RSA_PSS_SALTLEN_DIGEST) != 1) {
                set_reason(reason, rn, "RSA-PSS verification setup failed");
                EVP_MD_CTX_free(mctx);
                free(der);
                free(input);
                return 0;
            }
        }
        if (strcmp(alg, "EdDSA") == 0 || strcmp(alg, "Ed25519") == 0
            || mldsa_jws_sig_len(alg) != 0) {
            /* Ed25519 and pure ML-DSA are one-shot: EVP_DigestVerifyInit with
             * a NULL digest, then the message passed directly. */
            if (EVP_DigestVerify(mctx, tosig, tosiglen,
                                 (const unsigned char *)input,
                                 hl + 1 + pl) == 1) {
                ok = 1;
            } else {
                set_reason(reason, rn, "signature verification failed");
            }
        } else {
            EVP_DigestVerifyUpdate(mctx, input, hl + 1 + pl);
            if (EVP_DigestVerifyFinal(mctx, tosig, tosiglen) == 1) {
                ok = 1;
            } else {
                set_reason(reason, rn, "signature verification failed");
            }
        }
    } else {
        set_reason(reason, rn, "EVP_DigestVerifyInit failed");
    }
    EVP_MD_CTX_free(mctx);
    free(der);
    free(input);
    return ok;
}

static const char *json_str(const cJSON *o, const char *key) {
    if (o == NULL) {
        return NULL;
    }
    const cJSON *v = cJSON_GetObjectItem(o, key);
    if (v == NULL || !cJSON_IsString(v)) {
        return NULL;
    }
    return v->valuestring;
}

static int64_t json_int(const cJSON *o, const char *key, int *present) {
    if (present != NULL) {
        *present = 0;
    }
    if (o == NULL) {
        return 0;
    }
    const cJSON *v = cJSON_GetObjectItem(o, key);
    if (v == NULL || !cJSON_IsNumber(v)) {
        return 0;
    }
    if (present != NULL) {
        *present = 1;
    }
    return (int64_t)v->valuedouble;
}

/* cJSON preserves duplicate object members as a linked list; reject any
 * duplicate member name recursively before interpreting claims (RFC 8725). */
static int cJSON_has_duplicate_keys(const cJSON *node) {
    if (node == NULL)
        return 0;
    if (cJSON_IsObject(node)) {
        for (const cJSON *a = node->child; a != NULL; a = a->next) {
            if (a->string == NULL)
                continue;
            for (const cJSON *b = a->next; b != NULL; b = b->next) {
                if (b->string != NULL && strcmp(a->string, b->string) == 0)
                    return 1;
            }
            if (cJSON_has_duplicate_keys(a))
                return 1;
        }
    } else if (cJSON_IsArray(node)) {
        for (const cJSON *it = node->child; it != NULL; it = it->next) {
            if (cJSON_has_duplicate_keys(it))
                return 1;
        }
    }
    return 0;
}

static int jwt_hash_alg_ok(const char *alg) {
    static const char *const algs[] = {
        "sha-256", "sha-384", "sha-512",
        "sha3-256", "sha3-384", "sha3-512", "jkt"
    };
    if (alg == NULL)
        return 0;
    for (size_t i = 0; i < sizeof algs / sizeof algs[0]; i++) {
        if (strcmp(alg, algs[i]) == 0)
            return 1;
    }
    return 0;
}

static int jwt_cap_params_too_large(const cJSON *cap) {
    const cJSON *params;
    char *s;
    size_t n;
    if (cap == NULL || !cJSON_IsObject(cap))
        return 1;
    params = cJSON_GetObjectItem(cap, "params");
    if (params == NULL || cJSON_IsNull(params))
        return 0;
    s = cJSON_PrintUnformatted(params);
    if (s == NULL)
        return 1;
    n = strlen(s);
    cJSON_free(s);
    return n > 512;
}

static int jwt_cap_fields_ok(const cJSON *cap) {
    if (cap == NULL || !cJSON_IsObject(cap))
        return 0;
    const char *scheme = json_str(cap, "scheme");
    const char *id = json_str(cap, "id");
    if (scheme == NULL || id == NULL)
        return 0;
    size_t sl = strlen(scheme), il = strlen(id);
    return sl >= 1 && sl <= 128 && il >= 1 && il <= 256;
}

static int jwt_b64u_encode(const unsigned char *in, size_t n,
                           char *out, size_t cap) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    if (cap == 0)
        return 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < n) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < n) v |= (unsigned)in[i + 2];
        size_t keep = i + 3 <= n ? 4 : (n - i) + 1;
        for (size_t k = 0; k < keep; k++) {
            if (o + 1 >= cap)
                return 0;
            out[o++] = tbl[(v >> (18 - 6 * k)) & 0x3f];
        }
    }
    out[o] = '\0';
    return 1;
}

static const EVP_MD *jwt_md_for_alg(const char *alg) {
    if (alg == NULL) return NULL;
    if (strcmp(alg, "sha-256") == 0) return EVP_sha256();
    if (strcmp(alg, "sha-384") == 0) return EVP_sha384();
    if (strcmp(alg, "sha-512") == 0) return EVP_sha512();
    if (strcmp(alg, "sha3-256") == 0) return EVP_sha3_256();
    if (strcmp(alg, "sha3-384") == 0) return EVP_sha3_384();
    if (strcmp(alg, "sha3-512") == 0) return EVP_sha3_512();
    return NULL;
}

/* Compute base64url(hash_alg(SPKI DER)) for an EVP_PKEY; "jkt" uses the
 * RFC 7638 JWK thumbprint instead of a SPKI digest. */
static int jwt_key_binding(EVP_PKEY *key, const char *hash_alg,
                           char *out, size_t cap) {
    if (key == NULL || hash_alg == NULL)
        return 0;
    if (strcmp(hash_alg, "jkt") == 0) {
        cJSON *j = aick_pkey_to_jwk(key, NULL, 0);
        if (j == NULL)
            return 0;
        int ok = aick_jwk_thumbprint(j, out, cap) == 0;
        cJSON_Delete(j);
        return ok;
    }
    const EVP_MD *md = jwt_md_for_alg(hash_alg);
    unsigned char *der = NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    int len, ok;
    if (md == NULL)
        return 0;
    len = i2d_PUBKEY(key, &der);
    if (len <= 0) {
        OPENSSL_free(der);
        return 0;
    }
    ok = EVP_Digest(der, (size_t)len, digest, &dlen, md, NULL) == 1
         && jwt_b64u_encode(digest, dlen, out, cap);
    OPENSSL_free(der);
    return ok;
}

static int jwt_aud_valid(const cJSON *aud) {
    if (aud == NULL)
        return 0;
    if (cJSON_IsString(aud))
        return aud->valuestring != NULL && aud->valuestring[0] != '\0';
    if (cJSON_IsArray(aud)) {
        if (aud->child == NULL)
            return 0;
        for (const cJSON *it = aud->child; it != NULL; it = it->next) {
            if (!cJSON_IsString(it) || it->valuestring == NULL ||
                it->valuestring[0] == '\0')
                return 0;
        }
        return 1;
    }
    return 0;
}

static int jwt_aud_contains(const cJSON *aud, const char *want) {
    if (aud == NULL || want == NULL)
        return 0;
    if (cJSON_IsString(aud))
        return aud->valuestring != NULL && strcmp(aud->valuestring, want) == 0;
    if (cJSON_IsArray(aud)) {
        for (const cJSON *it = aud->child; it != NULL; it = it->next) {
            if (cJSON_IsString(it) && it->valuestring != NULL &&
                strcmp(it->valuestring, want) == 0)
                return 1;
        }
    }
    return 0;
}

static int jwt_str_ok(const char *s, size_t min, size_t max) {
    if (s == NULL)
        return 0;
    size_t n = strlen(s);
    return n >= min && n <= max;
}

/* ── AIC-JWT capability glob / params / PA (aicjwt/capmatch.go) ─────── */

#define JWT_MAX_TOKENS 64
#define JWT_TOKEN_LEN 256
typedef struct { char s[JWT_TOKEN_LEN]; } jwt_tok_t;

static int jwt_add_token(jwt_tok_t *out, int max, int *n, const char *s,
                         size_t len, const char *lit) {
    if (*n >= max)
        return 0;
    if (lit != NULL) {
        snprintf(out[*n].s, sizeof out[*n].s, "%s", lit);
    } else {
        if (len >= sizeof out[*n].s)
            len = sizeof out[*n].s - 1;
        memcpy(out[*n].s, s, len);
        out[*n].s[len] = '\0';
    }
    (*n)++;
    return 1;
}

static int jwt_tokenize(const char *in, jwt_tok_t *out, int max, int *nout) {
    *nout = 0;
    if (in == NULL)
        return 1;
    const char *seg = in;
    int first_seg = 1;
    for (;;) {
        const char *colon = strchr(seg, ':');
        size_t seglen = colon != NULL ? (size_t)(colon - seg) : strlen(seg);
        if (!first_seg && !jwt_add_token(out, max, nout, NULL, 0, ":"))
            return 0;
        first_seg = 0;
        if (seglen == 1 && seg[0] == '*') {
            if (!jwt_add_token(out, max, nout, NULL, 0, "*")) return 0;
        } else if (seglen == 2 && seg[0] == '*' && seg[1] == '*') {
            if (!jwt_add_token(out, max, nout, NULL, 0, "**")) return 0;
        } else {
            const char *part = seg;
            const char *segend = seg + seglen;
            int first_part = 1;
            while (part <= segend) {
                const char *slash = memchr(part, '/', (size_t)(segend - part));
                size_t plen = slash != NULL ? (size_t)(slash - part)
                                            : (size_t)(segend - part);
                if (!first_part && !jwt_add_token(out, max, nout, NULL, 0, "/"))
                    return 0;
                first_part = 0;
                if (!jwt_add_token(out, max, nout, part, plen, NULL)) return 0;
                if (slash == NULL) break;
                part = slash + 1;
            }
        }
        if (colon == NULL) break;
        seg = colon + 1;
    }
    return 1;
}

static int jwt_match_token_at(const char *p, size_t pi, const char *t, size_t ti) {
    for (;;) {
        if (p[pi] == '\0')
            return t[ti] == '\0';
        char c = p[pi];
        if (c == '*') {
            for (size_t k = ti; ; k++) {
                if (jwt_match_token_at(p, pi + 1, t, k))
                    return 1;
                if (t[k] == '\0') return 0;
            }
        } else if (c == '{') {
            const char *end = strchr(p + pi + 1, '}');
            if (end == NULL) return 0;
            const char *alt = p + pi + 1;
            while (alt <= end) {
                const char *comma = memchr(alt, ',', (size_t)(end - alt));
                const char *altend = comma != NULL ? comma : end;
                size_t alen = (size_t)(altend - alt);
                if (ti + alen <= strlen(t) &&
                    memcmp(t + ti, alt, alen) == 0 &&
                    jwt_match_token_at(p, (size_t)(end - p) + 1, t, ti + alen))
                    return 1;
                if (comma == NULL) break;
                alt = comma + 1;
            }
            return 0;
        } else if (c == '[') {
            const char *end = strchr(p + pi + 1, ']');
            if (end == NULL || t[ti] == '\0') return 0;
            int hit = 0;
            for (const char *q = p + pi + 1; q < end; q++) {
                if (q + 2 < end && q[1] == '-') {
                    if ((unsigned char)q[0] <= (unsigned char)t[ti] &&
                        (unsigned char)t[ti] <= (unsigned char)q[2]) hit = 1;
                    q += 2;
                } else if (*q == t[ti]) {
                    hit = 1;
                }
            }
            if (!hit) return 0;
            pi = (size_t)(end - p) + 1;
            ti++;
        } else {
            if (t[ti] == '\0' || t[ti] != c) return 0;
            pi++;
            ti++;
        }
    }
}

static int jwt_match_tokens(const jwt_tok_t *p, int pn, const jwt_tok_t *t, int tn) {
    signed char memo[JWT_MAX_TOKENS + 1][JWT_MAX_TOKENS + 1];
    memset(memo, -1, sizeof memo);
    /* iterative worklist over suffix lengths */
    for (int i = pn; i >= 0; i--) {
        for (int j = tn; j >= 0; j--) {
            int res = 0;
            if (i == pn) {
                res = (j == tn);
            } else if (strcmp(p[i].s, "**") == 0) {
                for (int k = j + 1; k <= tn && !res; k++)
                    res = memo[i + 1][k] == 1;
            } else if (strcmp(p[i].s, "*") == 0) {
                res = j < tn && strcmp(t[j].s, "/") != 0 &&
                      strcmp(t[j].s, ":") != 0 && memo[i + 1][j + 1] == 1;
            } else if (j < tn) {
                res = jwt_match_token_at(p[i].s, 0, t[j].s, 0) &&
                      memo[i + 1][j + 1] == 1;
            }
            memo[i][j] = (signed char)(res ? 1 : 0);
        }
    }
    return memo[0][0] == 1;
}

static int jwt_has_char(const jwt_tok_t *ps, int pn, const char *needle) {
    for (int i = 0; i < pn; i++)
        if (strstr(ps[i].s, needle) != NULL) return 1;
    return 0;
}

static int jwt_pattern_score(const char *pattern, const char *target, int *ok) {
    *ok = 0;
    char pbuf[1024], tbuf[1024];
    snprintf(pbuf, sizeof pbuf, "%s", pattern != NULL ? pattern : "");
    snprintf(tbuf, sizeof tbuf, "%s", target != NULL ? target : "");
    const char *pcolon = strchr(pbuf, ':');
    if (pcolon != NULL && strchr(pcolon + 1, ':') == NULL &&
        strcmp(pcolon + 1, "*") == 0) {
        const char *tcolon = strchr(tbuf, ':');
        if (tcolon != NULL &&
            (size_t)(pcolon - pbuf) == (size_t)(tcolon - tbuf) &&
            memcmp(pbuf, tbuf, (size_t)(pcolon - pbuf)) == 0) {
            *ok = 1;
            return 1;
        }
        return 0;
    }
    jwt_tok_t ps[JWT_MAX_TOKENS], ts[JWT_MAX_TOKENS];
    int pn = 0, tn = 0;
    if (!jwt_tokenize(pbuf, ps, JWT_MAX_TOKENS, &pn) ||
        !jwt_tokenize(tbuf, ts, JWT_MAX_TOKENS, &tn) ||
        !jwt_match_tokens(ps, pn, ts, tn))
        return 0;
    *ok = 1;
    if (jwt_has_char(ps, pn, "**")) return 4;
    if (jwt_has_char(ps, pn, "*")) return 5;
    if (jwt_has_char(ps, pn, "{")) return 3;
    if (jwt_has_char(ps, pn, "[")) return 2;
    return 6;
}

static int jwt_params_within(const cJSON *grant, const cJSON *agent) {
    if (grant == NULL || cJSON_IsNull(grant))
        return 1;
    if (cJSON_IsObject(grant)) {
        if (!cJSON_IsObject(agent))
            return 0;
        for (const cJSON *a = agent->child; a != NULL; a = a->next) {
            const cJSON *g = cJSON_GetObjectItemCaseSensitive(grant, a->string);
            if (g == NULL || !jwt_params_within(g, a))
                return 0;
        }
        for (const cJSON *g = grant->child; g != NULL; g = g->next) {
            if (cJSON_GetObjectItemCaseSensitive(agent, g->string) == NULL)
                return 0;
        }
        return 1;
    }
    if (cJSON_IsNumber(grant)) {
        return cJSON_IsNumber(agent) &&
               agent->valuedouble <= grant->valuedouble;
    }
    if (cJSON_IsString(grant)) {
        return cJSON_IsString(agent) &&
               strcmp(agent->valuestring, grant->valuestring) == 0;
    }
    if (cJSON_IsBool(grant)) {
        return cJSON_IsBool(agent) &&
               cJSON_IsTrue(agent) == cJSON_IsTrue(grant);
    }
    if (cJSON_IsArray(grant)) {
        if (!cJSON_IsArray(agent))
            return 0;
        for (const cJSON *a = agent->child; a != NULL; a = a->next) {
            int found = 0;
            for (const cJSON *g = grant->child; g != NULL; g = g->next) {
                if (cJSON_Compare(a, g, 1)) {
                    found = 1;
                    break;
                }
            }
            if (!found) return 0;
        }
        return 1;
    }
    return cJSON_Compare(grant, agent, 1);
}

static int jwt_cap_pattern(const cJSON *c, char *buf, size_t cap) {
    const char *scheme = json_str(c, "scheme");
    const char *id = json_str(c, "id");
    if (scheme == NULL || id == NULL)
        return 0;
    snprintf(buf, cap, "%s:%s", scheme, id);
    return 1;
}

static int jwt_match_capabilities(const cJSON *caps, const char *scheme,
                                  const char *id) {
    char target[1024];
    snprintf(target, sizeof target, "%s:%s", scheme != NULL ? scheme : "",
             id != NULL ? id : "");
    int best = 0;
    if (!cJSON_IsArray(caps))
        return 0;
    for (const cJSON *c = caps->child; c != NULL; c = c->next) {
        if (!cJSON_IsObject(c))
            continue;
        char pat[1024];
        if (!jwt_cap_pattern(c, pat, sizeof pat))
            continue;
        int ok = 0;
        int score = jwt_pattern_score(pat, target, &ok);
        if (ok && score > best) best = score;
    }
    return best > 0;
}

static int jwt_capability_subset(const cJSON *agent, const cJSON *grants) {
    char target[1024];
    if (!cJSON_IsObject(agent) || !jwt_cap_pattern(agent, target, sizeof target))
        return 0;
    int best = 0;
    if (!cJSON_IsArray(grants))
        return 0;
    for (const cJSON *g = grants->child; g != NULL; g = g->next) {
        if (!cJSON_IsObject(g))
            continue;
        char pat[1024];
        if (!jwt_cap_pattern(g, pat, sizeof pat))
            continue;
        int ok = 0;
        int score = jwt_pattern_score(pat, target, &ok);
        if (!ok || score <= best)
            continue;
        const cJSON *gp = cJSON_GetObjectItem(g, "params");
        const cJSON *ap = cJSON_GetObjectItem(agent, "params");
        if (jwt_params_within(gp, ap))
            best = score;
    }
    return best > 0;
}

static int jwt_eval_constraints(const cJSON *cons, int strict, int64_t now,
                                const aick_bearer_opts_t *opts,
                                char *reason, size_t rn);

static int jwt_check_pa(const cJSON *outer, const cJSON *pa, int64_t now,
                        const aick_bearer_opts_t *opts, char *reason, size_t rn) {
    if (pa == NULL)
        return snprintf(reason, rn,
                        "representative mode requires PrincipalAuthorization material"), 0;
    if (!cJSON_IsObject(pa))
        return snprintf(reason, rn, "PA ver must be 1"), 0;
    int hv = 0;
    int64_t ver = json_int(pa, "ver", &hv);
    if (!hv || ver != 1)
        return snprintf(reason, rn, "PA ver must be 1"), 0;
    const cJSON *oaic = cJSON_GetObjectItem(outer, "aic");
    const cJSON *oprin = oaic != NULL ? cJSON_GetObjectItem(oaic, "principal") : NULL;
    const cJSON *pprin = cJSON_GetObjectItem(pa, "principal");
    if (oprin == NULL || pprin == NULL || !cJSON_Compare(pprin, oprin, 1))
        return snprintf(reason, rn, "PA principal != outer aic.principal"), 0;
    const cJSON *dp = cJSON_GetObjectItem(pa, "delegation_policy");
    const char *am = dp != NULL && cJSON_IsObject(dp)
                         ? json_str(dp, "allowed_mode") : NULL;
    if (am == NULL || strcmp(am, "representative_allowed") != 0)
        return snprintf(reason, rn,
                        "delegation policy does not allow representative mode"), 0;
    const cJSON *caps = cJSON_GetObjectItem(oaic, "capabilities");
    const cJSON *grants = cJSON_GetObjectItem(pa, "grants");
    if (cJSON_IsArray(caps)) {
        for (const cJSON *c = caps->child; c != NULL; c = c->next) {
            if (!jwt_cap_fields_ok(c))
                return snprintf(reason, rn,
                                "PA capability scheme/id missing or out of range"), 0;
            if (!jwt_capability_subset(c, grants)) {
                const char *s = json_str(c, "scheme");
                const char *id = json_str(c, "id");
                return snprintf(reason, rn,
                                "capability %s:%s not within P_grants",
                                s != NULL ? s : "", id != NULL ? id : ""), 0;
            }
        }
    }
    if (cJSON_IsArray(grants)) {
        for (const cJSON *g = grants->child; g != NULL; g = g->next) {
            if (!jwt_cap_fields_ok(g))
                return snprintf(reason, rn,
                                "PA grant scheme/id missing or out of range"), 0;
            const cJSON *p = cJSON_GetObjectItem(g, "params");
            if (p != NULL && !cJSON_IsNull(p) && jwt_cap_params_too_large(g))
                return snprintf(reason, rn, "PA grants params exceed 512 bytes"), 0;
        }
    }
    const cJSON *pcons = cJSON_GetObjectItem(pa, "constraints");
    if (cJSON_IsArray(pcons)) {
        for (const cJSON *c = pcons->child; c != NULL; c = c->next) {
            if (!jwt_cap_fields_ok(c))
                return snprintf(reason, rn,
                                "PA constraint scheme/id missing or out of range"), 0;
            if (jwt_cap_params_too_large(c))
                return snprintf(reason, rn, "PA constraints params exceed 512 bytes"), 0;
        }
    }
    char creason[384] = "";
    if (!jwt_eval_constraints(pcons, opts != NULL && opts->constraint_strict,
                              now, opts, creason, sizeof creason)) {
        return snprintf(reason, rn, "PA constraints: %s", creason), 0;
    }
    return 1;
}

/* ── AIC-JWT step 7 constraint evaluators (aicjwt/constraints.go) ────── */

#ifdef _WIN32
static int aic_inet_pton(int af, const char *src, void *dst) {
    return InetPtonA(af, src, dst) == 1 ? 1 : 0;
}
static void aic_gmtime_r(const time_t *t, struct tm *out) {
    gmtime_s(out, t);
}
#else
#define aic_inet_pton inet_pton
#define aic_gmtime_r gmtime_r
#endif

static int jwt_parse_ip(const char *s, unsigned char out[16], int *v6) {
    if (s == NULL || s[0] == '\0')
        return 0;
    if (aic_inet_pton(AF_INET, s, out) == 1) {
        *v6 = 0;
        return 1;
    }
    if (aic_inet_pton(AF_INET6, s, out) == 1) {
        *v6 = 1;
        return 1;
    }
    return 0;
}

static int jwt_ip_in_cidr(const unsigned char ip[16], int ipv6,
                          const unsigned char net[16], int netv6, int ones) {
    if (ipv6 != netv6)
        return 0;
    int maxbits = netv6 ? 128 : 32;
    if (ones < 0 || ones > maxbits)
        return 0;
    int full = ones / 8, rem = ones % 8;
    for (int i = 0; i < full; i++) {
        if (ip[i] != net[i])
            return 0;
    }
    if (rem != 0) {
        unsigned char mask = (unsigned char)(0xff << (8 - rem));
        if ((ip[full] & mask) != (net[full] & mask))
            return 0;
    }
    return 1;
}

typedef struct {
    char scheme[64];
    aick_jwt_scheme_plugin_fn fn;
    void *ud;
} jwt_plugin_slot_t;

struct aick_jwt_plugin_registry {
    jwt_plugin_slot_t slots[64];
    size_t n;
};

aick_jwt_plugin_registry_t *aick_jwt_plugin_registry_new(void) {
    return calloc(1, sizeof(aick_jwt_plugin_registry_t));
}
void aick_jwt_plugin_registry_free(aick_jwt_plugin_registry_t *r) { free(r); }

static jwt_plugin_slot_t *jwt_plugin_slot(const aick_jwt_plugin_registry_t *r,
                                          const char *scheme) {
    if (r == NULL || scheme == NULL) return NULL;
    for (size_t i = 0; i < r->n; i++)
        if (strcmp(r->slots[i].scheme, scheme) == 0)
            return (jwt_plugin_slot_t *)&r->slots[i];
    return NULL;
}
int aick_jwt_plugin_find(const aick_jwt_plugin_registry_t *r, const char *scheme) {
    return jwt_plugin_slot(r, scheme) != NULL;
}
size_t aick_jwt_plugin_count(const aick_jwt_plugin_registry_t *r) {
    return r != NULL ? r->n : 0;
}
int aick_jwt_plugin_register(aick_jwt_plugin_registry_t *r, const char *scheme,
                             aick_jwt_scheme_plugin_fn fn, void *ud,
                             char *err, size_t ern) {
    if (r == NULL || fn == NULL) {
        if (err && ern) snprintf(err, ern, "plugin: nil plugin");
        return -1;
    }
    if (scheme == NULL || scheme[0] == '\0') {
        if (err && ern) snprintf(err, ern, "plugin: empty scheme");
        return -1;
    }
    if (strlen(scheme) >= sizeof r->slots[0].scheme) {
        if (err && ern) snprintf(err, ern, "plugin: scheme too long");
        return -1;
    }
    if (jwt_plugin_slot(r, scheme) != NULL) {
        if (err && ern) snprintf(err, ern, "plugin: scheme \"%s\" already registered", scheme);
        return -1;
    }
    if (r->n >= 64) {
        if (err && ern) snprintf(err, ern, "plugin: registry full");
        return -1;
    }
    jwt_plugin_slot_t *s = &r->slots[r->n++];
    snprintf(s->scheme, sizeof s->scheme, "%s", scheme);
    s->fn = fn;
    s->ud = ud;
    return 0;
}

static int jwt_eval_constraint_one(const cJSON *c, int strict, int64_t now,
                                   const aick_bearer_opts_t *opts,
                                   char *reason, size_t rn) {
    const char *scheme = json_str(c, "scheme");
    const char *id = json_str(c, "id");
    const cJSON *params = cJSON_GetObjectItem(c, "params");
    if (scheme == NULL || strcmp(scheme, "varwof/constraint-v1") != 0) {
        snprintf(reason, rn,
                 "constraint scheme \"%s\" not allowed (must be varwof/constraint-v1)",
                 scheme != NULL ? scheme : "");
        return 0;
    }
    if (id == NULL)
        id = "";
    if (strcmp(id, "allowed-cidr") == 0) {
        if (params == NULL || !cJSON_IsArray(params)) {
            snprintf(reason, rn,
                     "allowed-cidr: params must be a JSON array of CIDR strings");
            return 0;
        }
        unsigned char ip[16];
        int ipv6 = 0;
        if (opts == NULL || opts->source_ip == NULL ||
            !jwt_parse_ip(opts->source_ip, ip, &ipv6)) {
            snprintf(reason, rn, "allowed-cidr: no source IP in request context");
            return 0;
        }
        for (const cJSON *it = params->child; it != NULL; it = it->next) {
            if (!cJSON_IsString(it) || it->valuestring == NULL) {
                snprintf(reason, rn,
                         "allowed-cidr: params must be a JSON array of CIDR strings");
                return 0;
            }
            const char *cidr = it->valuestring;
            const char *slash = strchr(cidr, '/');
            char ipbuf[64];
            if (slash == NULL || (size_t)(slash - cidr) >= sizeof ipbuf) {
                snprintf(reason, rn, "allowed-cidr: invalid CIDR \"%s\"",
                         cidr);
                return 0;
            }
            memcpy(ipbuf, cidr, (size_t)(slash - cidr));
            ipbuf[slash - cidr] = '\0';
            char *end = NULL;
            long ones = strtol(slash + 1, &end, 10);
            unsigned char net[16];
            int netv6 = 0;
            int maxbits;
            if (!jwt_parse_ip(ipbuf, net, &netv6) || end == slash + 1 ||
                *end != '\0') {
                snprintf(reason, rn, "allowed-cidr: invalid CIDR \"%s\"",
                         cidr);
                return 0;
            }
            maxbits = netv6 ? 128 : 32;
            if (ones < 0 || ones > maxbits) {
                snprintf(reason, rn, "allowed-cidr: invalid CIDR \"%s\"",
                         cidr);
                return 0;
            }
            if (jwt_ip_in_cidr(ip, ipv6, net, netv6, (int)ones))
                return 1;
        }
        snprintf(reason, rn, "allowed-cidr: source IP %s not in allowed ranges",
                 opts->source_ip);
        return 0;
    }
    if (strcmp(id, "max-concurrent") == 0) {
        if (params == NULL || !cJSON_IsObject(params)) {
            snprintf(reason, rn,
                     "max-concurrent: params must be a JSON object {\"max\": N}");
            return 0;
        }
        for (const cJSON *it = params->child; it != NULL; it = it->next) {
            if (it->string == NULL || strcmp(it->string, "max") != 0) {
                snprintf(reason, rn,
                         "max-concurrent: params must be {\"max\": N}");
                return 0;
            }
        }
        const cJSON *m = cJSON_GetObjectItem(params, "max");
        if (m == NULL || !cJSON_IsNumber(m) ||
            !(m->valuedouble >= 1 && m->valuedouble <= 1024) ||
            m->valuedouble != (double)(int)m->valuedouble) {
            snprintf(reason, rn, "max-concurrent: params must be {\"max\": N}");
            return 0;
        }
        long long maxv = (long long)m->valuedouble;
        if (maxv < 1 || maxv > 1024) {
            snprintf(reason, rn,
                     "max-concurrent: max %lld must be in 1..1024", maxv);
            return 0;
        }
        int cc = opts != NULL ? opts->concurrent_count : 0;
        if (cc >= maxv) {
            snprintf(reason, rn,
                     "max-concurrent: concurrent count %d exceeds max %lld",
                     cc, maxv);
            return 0;
        }
        return 1;
    }
    if (strcmp(id, "time-window") == 0) {
        const char *start = params != NULL && cJSON_IsObject(params)
                                ? json_str(params, "start") : NULL;
        const char *end = params != NULL && cJSON_IsObject(params)
                              ? json_str(params, "end") : NULL;
        if (params == NULL || !cJSON_IsObject(params) || start == NULL ||
            end == NULL) {
            snprintf(reason, rn,
                     "time-window: params must be {\"start\":...,\"end\":...}");
            return 0;
        }
        int sh, sm, eh, em;
        if (strlen(start) != 5 || start[2] != ':' ||
            start[0] < '0' || start[0] > '9' ||
            start[1] < '0' || start[1] > '9' ||
            start[3] < '0' || start[3] > '9' ||
            start[4] < '0' || start[4] > '9') {
            snprintf(reason, rn, "time-window: invalid HH:MM \"%s\"", start);
            return 0;
        }
        sh = (start[0] - '0') * 10 + (start[1] - '0');
        sm = (start[3] - '0') * 10 + (start[4] - '0');
        if (sh > 23 || sm > 59) {
            snprintf(reason, rn, "time-window: invalid HH:MM \"%s\"", start);
            return 0;
        }
        if (strlen(end) != 5 || end[2] != ':' ||
            end[0] < '0' || end[0] > '9' ||
            end[1] < '0' || end[1] > '9' ||
            end[3] < '0' || end[3] > '9' ||
            end[4] < '0' || end[4] > '9') {
            snprintf(reason, rn, "time-window: invalid HH:MM \"%s\"", end);
            return 0;
        }
        eh = (end[0] - '0') * 10 + (end[1] - '0');
        em = (end[3] - '0') * 10 + (end[4] - '0');
        if (eh > 23 || em > 59) {
            snprintf(reason, rn, "time-window: invalid HH:MM \"%s\"", end);
            return 0;
        }
        time_t t = now > 0 ? (time_t)now : time(NULL);
        struct tm tm;
        aic_gmtime_r(&t, &tm);
        int cur = tm.tm_hour * 60 + tm.tm_min;
        int s = sh * 60 + sm, e = eh * 60 + em;
        if (s <= e) {
            if (cur < s || cur > e) {
                snprintf(reason, rn,
                         "time-window: now %02d:%02d outside [%s,%s]",
                         tm.tm_hour, tm.tm_min, start, end);
                return 0;
            }
        } else if (cur < s && cur > e) {
            snprintf(reason, rn,
                     "time-window: now %02d:%02d outside overnight window [%s,%s]",
                     tm.tm_hour, tm.tm_min, start, end);
            return 0;
        }
        return 1;
    }
    if (strict) {
        snprintf(reason, rn,
                 "unknown constraint type \"%s\" (strict mode)", id);
        return 0;
    }
    return 1; /* non-strict unknown constraints are ignored */
}

static int jwt_eval_constraints(const cJSON *cons, int strict, int64_t now,
                                const aick_bearer_opts_t *opts,
                                char *reason, size_t rn) {
    if (cons == NULL || cJSON_IsNull(cons))
        return 1;
    if (!cJSON_IsArray(cons)) {
        snprintf(reason, rn, "constraints must be an array");
        return 0;
    }
    for (const cJSON *it = cons->child; it != NULL; it = it->next) {
        if (!cJSON_IsObject(it)) {
            snprintf(reason, rn, "constraint entry must be an object");
            return 0;
        }
        if (!jwt_eval_constraint_one(it, strict, now, opts, reason, rn))
            return 0;
    }
    return 1;
}

static int jwt_b64u_bn(const BIGNUM *bn, int fixed_bytes,
                       char *out, size_t cap) {
    int n = fixed_bytes > 0 ? fixed_bytes : BN_num_bytes(bn);
    if (bn == NULL || n <= 0)
        return 0;
    unsigned char *buf = malloc((size_t)n);
    if (buf == NULL)
        return 0;
    int got = fixed_bytes > 0 ? BN_bn2binpad(bn, buf, fixed_bytes)
                              : BN_bn2bin(bn, buf);
    int ok = got > 0 && jwt_b64u_encode(buf, (size_t)got, out, cap);
    free(buf);
    return ok;
}

/* RFC 7638 JWK thumbprint for EC / RSA / Ed25519 / ML-DSA presenter keys. */
static int jwt_pkey_jkt(EVP_PKEY *key, char *out, size_t cap) {
    char canon[16384];
    const char *crv = NULL;
    int coord = 0;
    if (EVP_PKEY_is_a(key, "EC")) {
        char gname[64] = { 0 };
        size_t glen = 0;
        if (EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME,
                                           gname, sizeof gname, &glen) != 1)
            return 0;
        if (strcmp(gname, "prime256v1") == 0 || strcmp(gname, "P-256") == 0 ||
            strcmp(gname, "secp256r1") == 0) {
            crv = "P-256"; coord = 32;
        } else if (strcmp(gname, "secp384r1") == 0 ||
                   strcmp(gname, "P-384") == 0) {
            crv = "P-384"; coord = 48;
        } else if (strcmp(gname, "secp521r1") == 0 ||
                   strcmp(gname, "P-521") == 0) {
            crv = "P-521"; coord = 66;
        } else {
            return 0;
        }
        BIGNUM *x = NULL, *y = NULL;
        char xb[160], yb[160];
        if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &x) != 1 ||
            EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &y) != 1 ||
            !jwt_b64u_bn(x, coord, xb, sizeof xb) ||
            !jwt_b64u_bn(y, coord, yb, sizeof yb)) {
            BN_free(x); BN_free(y);
            return 0;
        }
        BN_free(x); BN_free(y);
        snprintf(canon, sizeof canon,
                 "{\"crv\":\"%s\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}",
                 crv, xb, yb);
    } else if (EVP_PKEY_is_a(key, "RSA") || EVP_PKEY_is_a(key, "RSA-PSS")) {
        BIGNUM *n = NULL, *e = NULL;
        char nb[2048], eb[128];
        if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n) != 1 ||
            EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e) != 1 ||
            !jwt_b64u_bn(n, 0, nb, sizeof nb) ||
            !jwt_b64u_bn(e, 0, eb, sizeof eb)) {
            BN_free(n); BN_free(e);
            return 0;
        }
        BN_free(n); BN_free(e);
        snprintf(canon, sizeof canon,
                 "{\"e\":\"%s\",\"kty\":\"RSA\",\"n\":\"%s\"}", eb, nb);
    } else if (EVP_PKEY_is_a(key, "ED25519")) {
        unsigned char raw[32];
        size_t len = sizeof raw;
        char xb[128];
        if (EVP_PKEY_get_raw_public_key(key, raw, &len) != 1 || len != 32 ||
            !jwt_b64u_encode(raw, len, xb, sizeof xb))
            return 0;
        snprintf(canon, sizeof canon,
                 "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"%s\"}", xb);
    } else {
        const char *alg = NULL;
        unsigned char raw[8192];
        size_t len = sizeof raw;
        char pb[8200];
        if (EVP_PKEY_is_a(key, "ML-DSA-44")) alg = "ML-DSA-44";
        else if (EVP_PKEY_is_a(key, "ML-DSA-65")) alg = "ML-DSA-65";
        else if (EVP_PKEY_is_a(key, "ML-DSA-87")) alg = "ML-DSA-87";
        else return 0;
        if (EVP_PKEY_get_raw_public_key(key, raw, &len) != 1 ||
            !jwt_b64u_encode(raw, len, pb, sizeof pb))
            return 0;
        snprintf(canon, sizeof canon,
                 "{\"alg\":\"%s\",\"kty\":\"AKP\",\"pub\":\"%s\"}", alg, pb);
    }
    unsigned char digest[32];
    unsigned int dlen = 0;
    if (EVP_Digest(canon, strlen(canon), digest, &dlen, EVP_sha256(), NULL) != 1)
        return 0;
    return jwt_b64u_encode(digest, dlen, out, cap);
}

/* Validate the inner `da` JWT (when present) and outer/DA consistency. */
static int aick_validate_da(const cJSON *outer, const aick_bearer_opts_t *opts,
                            int64_t now, char *reason, size_t rn) {
    const cJSON *dav = cJSON_GetObjectItem(outer, "da");
    const cJSON *aic = cJSON_GetObjectItem(outer, "aic");
    const char *dm_outer = json_str(aic, "delegation_mode");
    int rc = 0;

    if (dav == NULL || cJSON_IsNull(dav)
        || (cJSON_IsString(dav) && dav->valuestring[0] == '\0')) {
        if (dm_outer != NULL && strcmp(dm_outer, "representative") == 0) {
            set_reason(reason, rn, "step4: representative mode requires a DA JWT");
            return 0;
        }
        int hi = 0, he = 0;
        int64_t iat = json_int(outer, "iat", &hi);
        int64_t exp = json_int(outer, "exp", &he);
        if (hi && he && exp - iat > 86400) {
            char msg[128];
            snprintf(msg, sizeof msg,
                     "step3: lightweight profile lifetime %lld exceeds max 86400",
                     (long long)(exp - iat));
            set_reason(reason, rn, msg);
            return 0;
        }
        return 1;
    }
    if (!cJSON_IsString(dav)) {
        set_reason(reason, rn, "step4: da claim must be a string");
        return 0;
    }
    if (opts == NULL ||
        (opts->principal_key == NULL && opts->principal_jwks == NULL)) {
        set_reason(reason, rn, "step4: DA principal key required to validate da JWT");
        return 0;
    }

    aick_jws_t jms;
    memset(&jms, 0, sizeof jms);
    aick_jws_split(dav->valuestring, &jms);
    unsigned char *hb = NULL, *pb = NULL;
    size_t hbl = 0, pbl = 0;
    cJSON *h = NULL, *p = NULL;
    EVP_PKEY *da_pkey = NULL;
    int da_pkey_owned = 0;
    char msg[512];
    if (jms.hdr_b64 == NULL || jms.pay_b64 == NULL ||
        aick_b64u_decode(jms.hdr_b64, strlen(jms.hdr_b64), &hb, &hbl) != 0 ||
        aick_b64u_decode(jms.pay_b64, strlen(jms.pay_b64), &pb, &pbl) != 0) {
        snprintf(msg, sizeof msg, "step4: DA parse: malformed JWS");
        set_reason(reason, rn, msg);
        goto out;
    }
    if (memchr(hb, '\0', hbl) != NULL || memchr(pb, '\0', pbl) != NULL) {
        set_reason(reason, rn, "step4: DA header or payload contains NUL");
        goto out;
    }
    h = cJSON_ParseWithOpts((const char *)hb, NULL, 1);
    p = cJSON_ParseWithOpts((const char *)pb, NULL, 1);
    if (h == NULL || p == NULL || !cJSON_IsObject(h) || !cJSON_IsObject(p) ||
        cJSON_has_duplicate_keys(h) || cJSON_has_duplicate_keys(p)) {
        set_reason(reason, rn, "step4: DA header or payload malformed");
        goto out;
    }
    const char *typ = json_str(h, "typ");
    const char *alg = json_str(h, "alg");
    const char *kid = json_str(h, "kid");
    if (typ == NULL || strcmp(typ, "aic+da+jwt") != 0) {
        set_reason(reason, rn, "step4: DA header typ must be aic+da+jwt");
        goto out;
    }
    if (alg == NULL || !alg_allowed(alg) || !alg_impl(alg) ||
        strcmp(alg, "none") == 0) {
        set_reason(reason, rn, "step4: DA alg missing or not supported");
        goto out;
    }
    if (opts->require_pqc && mldsa_jws_sig_len(alg) == 0) {
        snprintf(msg, sizeof msg,
                 "DA deployment policy requires ML-DSA; alg \"%s\" rejected", alg);
        set_reason(reason, rn, msg);
        goto out;
    }
    if (kid == NULL || kid[0] == '\0') {
        set_reason(reason, rn, "step4: DA kid required");
        goto out;
    }
    da_pkey = opts->principal_key;
    if (da_pkey == NULL) {
        const cJSON *dprin = cJSON_GetObjectItem(p, "principal");
        const char *dhash = dprin != NULL && cJSON_IsObject(dprin)
                                ? json_str(dprin, "hash_alg") : NULL;
        const char *dkh = dprin != NULL && cJSON_IsObject(dprin)
                              ? json_str(dprin, "key_hash") : NULL;
        if (opts->principal_material != NULL && dkh != NULL) {
            da_pkey = aick_principal_material_lookup_by_binding(
                opts->principal_material, dhash, dkh);
        }
        if (da_pkey == NULL && opts->principal_jwks != NULL) {
            da_pkey = aick_jwks_find_key(opts->principal_jwks, kid);
            if (da_pkey == NULL && dkh != NULL)
                da_pkey = aick_jwks_find_by_binding(opts->principal_jwks,
                                                     dhash, dkh);
        }
        if (da_pkey == NULL) {
            snprintf(msg, sizeof msg,
                     "step4: DA principal kid \"%s\" not resolvable", kid);
            set_reason(reason, rn, msg);
            goto out;
        }
        da_pkey_owned = 1;
    }
    const cJSON *crit = cJSON_GetObjectItem(h, "crit");
    if (crit != NULL && cJSON_IsArray(crit) && crit->child != NULL) {
        set_reason(reason, rn, "step4: unsupported critical DA header");
        goto out;
    }
    if (!aick_jws_verify(&jms, alg, da_pkey, reason, rn)) {
        snprintf(msg, sizeof msg, "step4: DA signature invalid: %s",
                 reason != NULL ? reason : "");
        set_reason(reason, rn, msg);
        goto out;
    }

    int has_ver = 0;
    int64_t ver = json_int(p, "ver", &has_ver);
    if (!has_ver || (ver != 2 && ver != 3)) {
        snprintf(msg, sizeof msg,
                 "step4: DA ver must be 3 (current) or 2 (legacy), got %lld",
                 (long long)ver);
        set_reason(reason, rn, msg);
        goto out;
    }
    const cJSON *akb = cJSON_GetObjectItem(p, "agent_key_binding");
    if (ver == 2) {
        if (akb != NULL && !cJSON_IsNull(akb)) {
            set_reason(reason, rn, "step4: DA ver must be 3 to carry agent_key_binding");
            goto out;
        }
    } else {
        if (akb == NULL || !cJSON_IsObject(akb)) {
            set_reason(reason, rn, "step4: DA ver=3 requires agent_key_binding");
            goto out;
        }
        const char *ha = json_str(akb, "hash_alg");
        const char *kh = json_str(akb, "key_hash");
        if (ha == NULL || strcmp(ha, "sha-256") != 0) {
            set_reason(reason, rn, "step4: DA agent_key_binding.hash_alg unsupported: this revision permits sha-256 only");
            goto out;
        }
        if (kh == NULL || kh[0] == '\0') {
            set_reason(reason, rn, "step4: DA agent_key_binding.key_hash required");
            goto out;
        }
        unsigned char *raw = NULL;
        size_t rawlen = 0;
        if (aick_b64u_decode(kh, strlen(kh), &raw, &rawlen) != 0 || rawlen != 32) {
            free(raw);
            set_reason(reason, rn, "step4: DA agent_key_binding.key_hash must decode to 32 bytes");
            goto out;
        }
        free(raw);
        if (opts->presenter_key == NULL) {
            set_reason(reason, rn, "step4: DA ver=3: agent_key_binding cannot be checked against cnf without the presenter key");
            goto out;
        }
        char got[256];
        if (!jwt_key_binding(opts->presenter_key, "sha-256", got, sizeof got) ||
            strcmp(got, kh) != 0) {
            set_reason(reason, rn, "step4: DA agent_key_binding does not match the presenter key");
            goto out;
        }
    }

    const char *iss = json_str(p, "iss");
    const char *sub = json_str(p, "sub");
    const cJSON *prin = cJSON_GetObjectItem(p, "principal");
    const char *realm = prin != NULL && cJSON_IsObject(prin) ? json_str(prin, "realm") : NULL;
    const char *pid = prin != NULL && cJSON_IsObject(prin) ? json_str(prin, "id") : NULL;
    const char *pkh = prin != NULL && cJSON_IsObject(prin) ? json_str(prin, "key_hash") : NULL;
    const char *phash = prin != NULL && cJSON_IsObject(prin) ? json_str(prin, "hash_alg") : NULL;
    const char *agent_id = json_str(p, "agent_id");
    const char *reason_code = NULL, *reason_desc = NULL;
    const cJSON *rsn = cJSON_GetObjectItem(p, "reason");
    if (rsn != NULL && cJSON_IsObject(rsn)) {
        reason_code = json_str(rsn, "code");
        reason_desc = json_str(rsn, "desc");
    }
    if (!jwt_str_ok(iss, 1, 256) || !jwt_str_ok(sub, 1, 256) ||
        !jwt_str_ok(agent_id, 1, 256) || !jwt_str_ok(realm, 1, 128) ||
        !jwt_str_ok(pid, 1, 256) || pkh == NULL || pkh[0] == '\0' ||
        phash == NULL || !jwt_hash_alg_ok(phash) ||
        !jwt_str_ok(reason_code, 1, 64) || !jwt_str_ok(reason_desc, 1, 512)) {
        set_reason(reason, rn, "step4: DA required claims missing or malformed");
        goto out;
    }
    if (!jwt_aud_valid(cJSON_GetObjectItem(p, "aud"))) {
        set_reason(reason, rn, "step4: DA aud required");
        goto out;
    }
    const char *dm = json_str(p, "delegation_mode");
    if (dm == NULL || (strcmp(dm, "authorized") != 0 &&
                       strcmp(dm, "representative") != 0)) {
        set_reason(reason, rn, "step4: DA delegation_mode invalid");
        goto out;
    }
    int has_ts = 0, has_exp = 0, has_rl = 0;
    int64_t ts = json_int(p, "ts", &has_ts);
    int64_t exp = json_int(p, "exp", &has_exp);
    int64_t rl = json_int(p, "requested_lifetime", &has_rl);
    if (!has_ts || ts == 0 || !has_exp || !has_rl ||
        rl < 1 || rl > 86400) {
        set_reason(reason, rn, "step4: DA ts/exp/requested_lifetime required or out of range");
        goto out;
    }
    if (exp != ts + rl) {
        set_reason(reason, rn, "step4: DA exp must equal ts+requested_lifetime");
        goto out;
    }
    if (now > exp) {
        set_reason(reason, rn, "step4: DA expired");
        goto out;
    }
    if (now - ts > rl) {
        set_reason(reason, rn, "step4: DA ts is stale (beyond requested_lifetime)");
        goto out;
    }
    int has_iat = 0;
    int64_t iat = json_int(p, "iat", &has_iat);
    if (has_iat && iat != ts) {
        set_reason(reason, rn, "step4: DA iat must equal ts when present");
        goto out;
    }
    const char *jti = json_str(p, "jti");
    const char *nonce = json_str(p, "nonce");
    if (!jwt_str_ok(jti, 1, 128) || nonce == NULL || nonce[0] == '\0' ||
        strcmp(jti, nonce) != 0) {
        set_reason(reason, rn, "step4: DA jti/nonce required and jti must equal nonce");
        goto out;
    }
    if (opts != NULL && opts->require_jti_nonce_match) {
        const char *ojti = json_str(outer, "jti");
        if (ojti == NULL || strcmp(ojti, nonce) != 0) {
            set_reason(reason, rn, "step4: outer jti does not match DA nonce");
            goto out;
        }
    }
    {
        unsigned char *raw = NULL;
        size_t rawlen = 0;
        if (aick_b64u_decode(nonce, strlen(nonce), &raw, &rawlen) != 0 || rawlen != 32) {
            free(raw);
            set_reason(reason, rn, "step4: DA nonce must be base64url of 32 bytes");
            goto out;
        }
        free(raw);
    }
    char subject[512];
    snprintf(subject, sizeof subject, "%s:%s", realm, pid);
    if (strcmp(iss, subject) != 0) {
        set_reason(reason, rn, "step4: DA iss does not equal principal realm:id");
        goto out;
    }
    if (strcmp(dm, "authorized") == 0) {
        if (strcmp(sub, agent_id) != 0) {
            set_reason(reason, rn, "step4: authorized mode: DA sub must be the agent");
            goto out;
        }
    } else if (strcmp(sub, subject) != 0) {
        set_reason(reason, rn, "step4: representative mode: DA sub must be the resource owner");
        goto out;
    }
    {
        const cJSON *caps = cJSON_GetObjectItem(p, "capabilities");
        const cJSON *cons = cJSON_GetObjectItem(p, "constraints");
        int nc = cJSON_IsArray(caps) ? cJSON_GetArraySize(caps) : 0;
        int ncons = cJSON_IsArray(cons) ? cJSON_GetArraySize(cons) : 0;
        if (nc < 1 || nc > 256 || ncons > 32) {
            set_reason(reason, rn, "step4: DA capabilities/constraints count invalid");
            goto out;
        }
        for (const cJSON *it = caps->child; it != NULL; it = it->next) {
            if (!jwt_cap_fields_ok(it)) {
                set_reason(reason, rn, "step4: DA capability scheme/id missing or out of range");
                goto out;
            }
            if (jwt_cap_params_too_large(it)) {
                set_reason(reason, rn, "step4: DA capabilities params exceed 512 bytes");
                goto out;
            }
        }
        if (cJSON_IsArray(cons)) {
            for (const cJSON *it = cons->child; it != NULL; it = it->next) {
                if (!jwt_cap_fields_ok(it)) {
                    set_reason(reason, rn, "step4: DA constraint scheme/id missing or out of range");
                    goto out;
                }
                if (jwt_cap_params_too_large(it)) {
                    set_reason(reason, rn, "step4: DA constraints params exceed 512 bytes");
                    goto out;
                }
            }
        }
    }
    {
        char got[256];
        if (!jwt_key_binding(da_pkey, phash, got, sizeof got) ||
            strcmp(got, pkh) != 0) {
            set_reason(reason, rn, "step4: DA principal key_hash mismatch");
            goto out;
        }
    }
    if (opts->nonce_check != NULL) {
        char nreason[256] = "";
        if (opts->nonce_check(nonce, nreason, sizeof nreason,
                              opts->nonce_ud) != 0) {
            if (nreason[0] != '\0') {
                snprintf(msg, sizeof msg, "step4: DA nonce reuse: %s", nreason);
                set_reason(reason, rn, msg);
            } else {
                set_reason(reason, rn, "step4: DA nonce reuse");
            }
            goto out;
        }
    }

    /* outer ↔ DA consistency */
    const cJSON *oaic = cJSON_GetObjectItem(outer, "aic");
    const cJSON *oprin = oaic != NULL ? cJSON_GetObjectItem(oaic, "principal") : NULL;
    if (oprin == NULL || !cJSON_Compare(oprin, prin, 1)) {
        set_reason(reason, rn, "step5: DA principal != outer aic.principal");
        goto out;
    }
    if (!cJSON_Compare(cJSON_GetObjectItem(oaic, "delegation_mode"),
                       cJSON_GetObjectItem(p, "delegation_mode"), 1)) {
        set_reason(reason, rn, "step5: DA delegation_mode != outer aic.delegation_mode");
        goto out;
    }
    if (!cJSON_Compare(cJSON_GetObjectItem(oaic, "capabilities"),
                       cJSON_GetObjectItem(p, "capabilities"), 1)) {
        set_reason(reason, rn, "step5: DA capabilities != outer aic.capabilities");
        goto out;
    }
    if (!cJSON_Compare(cJSON_GetObjectItem(oaic, "constraints"),
                       cJSON_GetObjectItem(p, "constraints"), 1)) {
        set_reason(reason, rn, "step5: DA constraints != outer aic.constraints");
        goto out;
    }
    int ho_exp = 0, ho_iat = 0;
    int64_t oexp = json_int(outer, "exp", &ho_exp);
    int64_t oiat = json_int(outer, "iat", &ho_iat);
    if (ho_exp && oexp > exp) {
        set_reason(reason, rn, "step5: outer exp exceeds DA exp");
        goto out;
    }
    if (ho_exp && ho_iat && oexp - oiat > rl) {
        set_reason(reason, rn, "step5: token lifetime exceeds DA requested_lifetime");
        goto out;
    }
    {
        const char *oiss = json_str(outer, "iss");
        if (oiss != NULL && !jwt_aud_contains(cJSON_GetObjectItem(p, "aud"), oiss)) {
            set_reason(reason, rn, "step5: DA aud does not include outer iss");
            goto out;
        }
    }
    rc = 1;
out:
    if (hb != NULL) free(hb);
    if (pb != NULL) free(pb);
    cJSON_Delete(h);
    cJSON_Delete(p);
    aick_jws_clear(&jms);
    if (da_pkey_owned)
        EVP_PKEY_free(da_pkey);
    return rc;
}

void aick_jwt_decision_free(aick_jwt_decision_t *d) {
    if (d == NULL)
        return;
    free(d->actor);
    free(d->executor);
    free(d->principal);
    if (d->capabilities != NULL) {
        for (size_t i = 0; i < d->ncapabilities; i++)
            free(d->capabilities[i]);
        free(d->capabilities);
    }
    if (d->notes != NULL) {
        for (size_t i = 0; i < d->nnotes; i++)
            free(d->notes[i]);
        free(d->notes);
    }
    memset(d, 0, sizeof *d);
}

int aick_bearer_decision(const cJSON *payload, aick_jwt_decision_t *out,
                         char *reason, size_t rn) {
    if (out == NULL || payload == NULL || !cJSON_IsObject(payload)) {
        set_reason(reason, rn, "jwt: missing aic claims");
        return 0;
    }
    memset(out, 0, sizeof *out);
    const cJSON *aic = cJSON_GetObjectItem(payload, "aic");
    if (aic == NULL || !cJSON_IsObject(aic)) {
        set_reason(reason, rn, "jwt: missing aic claims");
        return 0;
    }
    const char *sub = json_str(payload, "sub");
    const char *dm = json_str(aic, "delegation_mode");
    const cJSON *prin = cJSON_GetObjectItem(aic, "principal");
    const char *pid = prin != NULL && cJSON_IsObject(prin)
                          ? json_str(prin, "id") : NULL;
    if (sub == NULL || sub[0] == '\0' || dm == NULL || pid == NULL) {
        set_reason(reason, rn, "jwt: missing aic claims");
        return 0;
    }
    int rep = strcmp(dm, "representative") == 0;
    const char *actor = rep ? pid : sub;
    const char *executor = sub;
    if (rep) {
        const cJSON *act = cJSON_GetObjectItem(payload, "act");
        const char *asub = act != NULL && cJSON_IsObject(act)
                               ? json_str(act, "sub") : NULL;
        if (asub != NULL)
            executor = asub;
    }
    out->actor = aick_xstrdup(actor);
    out->executor = aick_xstrdup(executor);
    out->principal = aick_xstrdup(pid);
    if (out->actor == NULL || out->executor == NULL || out->principal == NULL)
        goto oom;
    const cJSON *caps = cJSON_GetObjectItem(aic, "capabilities");
    if (cJSON_IsArray(caps)) {
        size_t n = 0;
        for (const cJSON *c = caps->child; c != NULL; c = c->next) n++;
        out->capabilities = calloc(n ? n : 1, sizeof *out->capabilities);
        if (out->capabilities == NULL)
            goto oom;
        for (const cJSON *c = caps->child; c != NULL; c = c->next) {
            const char *cs = json_str(c, "scheme");
            const char *ci = json_str(c, "id");
            if (cs == NULL || ci == NULL)
                continue;
            size_t need = strlen(cs) + 1 + strlen(ci) + 1;
            char *id = malloc(need);
            if (id == NULL)
                goto oom;
            snprintf(id, need, "%s:%s", cs, ci);
            out->capabilities[out->ncapabilities++] = id;
        }
    }
    const cJSON *cons = cJSON_GetObjectItem(aic, "constraints");
    if (cJSON_IsArray(cons)) {
        size_t n = 0;
        for (const cJSON *c = cons->child; c != NULL; c = c->next) {
            const char *id = json_str(c, "id");
            if (id == NULL || strcmp(id, "allowed-cidr") == 0 ||
                strcmp(id, "max-concurrent") == 0 ||
                strcmp(id, "time-window") == 0)
                continue;
            n++;
        }
        if (n > 0) {
            out->notes = calloc(n, sizeof *out->notes);
            if (out->notes == NULL)
                goto oom;
            for (const cJSON *c = cons->child; c != NULL; c = c->next) {
                const char *id = json_str(c, "id");
                if (id == NULL || strcmp(id, "allowed-cidr") == 0 ||
                    strcmp(id, "max-concurrent") == 0 ||
                    strcmp(id, "time-window") == 0)
                    continue;
                size_t need = strlen(id) + 48;
                char *note = malloc(need);
                if (note == NULL)
                    goto oom;
                snprintf(note, need,
                         "audit: unknown constraint type \"%s\" ignored", id);
                out->notes[out->nnotes++] = note;
            }
        }
    }
    return 1;
oom:
    aick_jwt_decision_free(out);
    set_reason(reason, rn, "out of memory");
    return 0;
}

int aick_bearer_verify_ex(const char *token, EVP_PKEY *pubkey,
                          const char *expect_iss, const char *expect_aud,
                          int64_t now, const aick_bearer_opts_t *opts,
                          cJSON **header_out, cJSON **payload_out,
                          char *reason, size_t rn) {
    if (header_out != NULL) {
        *header_out = NULL;
    }
    if (payload_out != NULL) {
        *payload_out = NULL;
    }
    if (token == NULL) {
        set_reason(reason, rn, "malformed JWS compact serialization");
        return CLC_E_BAD_CONTENT;
    }
    if (strlen(token) > 64 * 1024) {
        char msg[96];
        snprintf(msg, sizeof msg, "step0: token size %zu exceeds max 65536",
                 strlen(token));
        set_reason(reason, rn, msg);
        return CLC_E_BAD_CONTENT;
    }
    aick_jws_t jms;
    memset(&jms, 0, sizeof jms);
    if (aick_jws_split(token, &jms) != 0) {
        set_reason(reason, rn, "malformed JWS compact serialization");
        return CLC_E_BAD_CONTENT;
    }
    unsigned char *hb = NULL, *pb = NULL;
    size_t hbl = 0, pbl = 0;
    cJSON *h = NULL, *p = NULL;
    int rc = CLC_E_BAD_CONTENT;

    if (aick_b64u_decode(jms.hdr_b64, strlen(jms.hdr_b64), &hb, &hbl) != 0 ||
        aick_b64u_decode(jms.pay_b64, strlen(jms.pay_b64), &pb, &pbl) != 0) {
        set_reason(reason, rn, "step1: outer token contains invalid base64url");
        goto out;
    }
    if (memchr(hb, '\0', hbl) != NULL || memchr(pb, '\0', pbl) != NULL) {
        set_reason(reason, rn, "step1: outer header or payload contains NUL");
        goto out;
    }
    h = cJSON_ParseWithOpts((const char *)hb, NULL, 1);
    p = cJSON_ParseWithOpts((const char *)pb, NULL, 1);
    if (h == NULL || p == NULL || !cJSON_IsObject(h) || !cJSON_IsObject(p)) {
        set_reason(reason, rn, "step1: outer header or payload malformed");
        goto out;
    }
    if (cJSON_has_duplicate_keys(h)) {
        set_reason(reason, rn,
                   "step1: outer header contains duplicate JSON member names");
        goto out;
    }
    if (cJSON_has_duplicate_keys(p)) {
        set_reason(reason, rn,
                   "step1: outer payload contains duplicate JSON member names");
        goto out;
    }

    /* ── Step 2: JOSE header checks (aicjwt CheckHeader, TypOuter) ── */
    const char *typ = json_str(h, "typ");
    if (typ == NULL || strcmp(typ, "aic+jwt") != 0) {
        char msg[128];
        snprintf(msg, sizeof msg,
                     "step2: unexpected typ \"%s\" (expected \"%s\")",
                     typ != NULL ? typ : "", "aic+jwt");
        set_reason(reason, rn, msg);
        goto out;
    }
    const char *alg = json_str(h, "alg");
    if (alg == NULL || alg[0] == '\0' || strcmp(alg, "none") == 0) {
        set_reason(reason, rn, "step2: alg missing or none");
        goto out;
    }
    if (!alg_allowed(alg)) {
        char msg[128];
        snprintf(msg, sizeof msg,
                     "step2: alg \"%s\" not in allowlist", alg);
        set_reason(reason, rn, msg);
        goto out;
    }
    if (opts != NULL && opts->require_pqc && mldsa_jws_sig_len(alg) == 0) {
        char msg[160];
        snprintf(msg, sizeof msg,
                 "step2: deployment policy requires ML-DSA; outer alg \"%s\" rejected",
                 alg);
        set_reason(reason, rn, msg);
        goto out;
    }
    const char *kid = json_str(h, "kid");
    if (kid == NULL || kid[0] == '\0') {
        set_reason(reason, rn, "step2: kid required");
        goto out;
    }
    const cJSON *crit = cJSON_GetObjectItem(h, "crit");
    if (crit != NULL && cJSON_IsArray(crit) && crit->child != NULL) {
        char msg[128];
        snprintf(msg, sizeof msg,
                 "step2: unsupported critical header \"%s\"",
                 cJSON_IsString(crit->child) && crit->child->valuestring != NULL
                     ? crit->child->valuestring
                     : "");
        set_reason(reason, rn, msg);
        goto out;
    }
    EVP_PKEY *outer_pkey = pubkey;
    int outer_pkey_owned = 0;
    if (outer_pkey == NULL && opts != NULL && opts->issuer_jwks != NULL) {
        outer_pkey = aick_jwks_find_key(opts->issuer_jwks, kid);
        if (outer_pkey == NULL) {
            char msg[256];
            snprintf(msg, sizeof msg, "step2: unknown issuer kid \"%s\"", kid);
            set_reason(reason, rn, msg);
            goto out;
        }
        outer_pkey_owned = 1;
    }
    if (outer_pkey == NULL) {
        set_reason(reason, rn, "step2: issuer public key required");
        goto out;
    }
    if (!aick_jws_verify(&jms, alg, outer_pkey, reason, rn)) {
        char msg[512];
        snprintf(msg, sizeof msg, "step1: outer signature invalid: %s",
                 reason);
        set_reason(reason, rn, msg);
        if (outer_pkey_owned) EVP_PKEY_free(outer_pkey);
        goto out;
    }
    if (outer_pkey_owned) {
        EVP_PKEY_free(outer_pkey);
        outer_pkey = NULL;
        outer_pkey_owned = 0;
    }

    /* ── Step 1(b): required payload shape (checkOuterRequired) ── */
    const char *iss = json_str(p, "iss");
    if (iss == NULL || iss[0] == '\0') {
        set_reason(reason, rn, "step1: iss required");
        goto out;
    }
    const char *sub = json_str(p, "sub");
    if (sub == NULL || sub[0] == '\0' || strlen(sub) > 256) {
        set_reason(reason, rn, "step1: sub (agentId) required, 1..256 chars");
        goto out;
    }
    const cJSON *aud = cJSON_GetObjectItem(p, "aud");
    if (aud == NULL || (cJSON_IsArray(aud) && aud->child == NULL) ||
        (!cJSON_IsString(aud) && !cJSON_IsArray(aud))) {
        set_reason(reason, rn, "step1: aud required");
        goto out;
    }
    if (cJSON_IsArray(aud)) {
        for (const cJSON *it = aud->child; it != NULL; it = it->next) {
            if (!cJSON_IsString(it) || it->valuestring == NULL ||
                it->valuestring[0] == '\0') {
                set_reason(reason, rn,
                           "step1: aud must not contain empty strings");
                goto out;
            }
        }
    }
    int has_iat = 0, has_exp = 0;
    int64_t iat = json_int(p, "iat", &has_iat);
    int64_t exp = json_int(p, "exp", &has_exp);
    if (!has_iat || !has_exp || exp <= iat) {
        set_reason(reason, rn,
                   "step1: iat/exp required and exp must be after iat");
        goto out;
    }
    const char *jti = json_str(p, "jti");
    if (jti == NULL || jti[0] == '\0') {
        set_reason(reason, rn, "step1: jti required");
        goto out;
    }
    const cJSON *cnf = cJSON_GetObjectItem(p, "cnf");
    const cJSON *jkt = NULL;
    if (cnf != NULL && cJSON_IsObject(cnf)) {
        jkt = cJSON_GetObjectItem(cnf, "jkt");
    }
    if (!(jkt != NULL && cJSON_IsString(jkt) && jkt->valuestring[0] != '\0')) {
        set_reason(reason, rn, "step1: cnf required");
        goto out;
    }
    const cJSON *aic = cJSON_GetObjectItem(p, "aic");
    if (aic == NULL || !cJSON_IsObject(aic)) {
        set_reason(reason, rn, "step1: aic claim required");
        goto out;
    }
    int has_ver = 0;
    int64_t aic_ver = json_int(aic, "ver", &has_ver);
    if (!has_ver || aic_ver != 1) {
        set_reason(reason, rn, "step1: aic.ver must be 1");
        goto out;
    }
    const cJSON *prin = cJSON_GetObjectItem(aic, "principal");
    const char *prealm = prin != NULL && cJSON_IsObject(prin) ? json_str(prin, "realm") : NULL;
    const char *pid = prin != NULL && cJSON_IsObject(prin) ? json_str(prin, "id") : NULL;
    const char *pkh = prin != NULL && cJSON_IsObject(prin) ? json_str(prin, "key_hash") : NULL;
    const char *phash = prin != NULL && cJSON_IsObject(prin) ? json_str(prin, "hash_alg") : NULL;
    if (prin == NULL || !cJSON_IsObject(prin) ||
        prealm == NULL || prealm[0] == '\0' || strlen(prealm) > 128 ||
        pid == NULL || pid[0] == '\0' || strlen(pid) > 256 ||
        pkh == NULL || pkh[0] == '\0') {
        set_reason(reason, rn,
                   "step1: aic.principal realm/id/key_hash required within "
                   "size limits");
        goto out;
    }
    if (phash == NULL || phash[0] == '\0') {
        set_reason(reason, rn, "step1: aic.principal.hash_alg required");
        goto out;
    }
    if (!jwt_hash_alg_ok(phash)) {
        char msg[256];
        snprintf(msg, sizeof msg,
                 "step1: unsupported aic.principal.hash_alg \"%s\"", phash);
        set_reason(reason, rn, msg);
        goto out;
    }
    {
        const char *dm = json_str(aic, "delegation_mode");
        if (dm == NULL || (strcmp(dm, "authorized") != 0
                           && strcmp(dm, "representative") != 0)) {
            set_reason(reason, rn,
                       "step1: aic.delegation_mode must be \"authorized\" or \"representative\"");
            goto out;
        }
    }
    const cJSON *caps = cJSON_GetObjectItem(aic, "capabilities");
    size_t ncaps = 0;
    if (caps != NULL && cJSON_IsArray(caps)) {
        for (const cJSON *it = caps->child; it != NULL; it = it->next) {
            if (!jwt_cap_fields_ok(it)) {
                set_reason(reason, rn,
                           "step1: aic.capabilities scheme/id missing or out of range");
                goto out;
            }
            if (jwt_cap_params_too_large(it)) {
                set_reason(reason, rn,
                           "step1: aic.capabilities params exceed 512 bytes");
                goto out;
            }
            ncaps++;
        }
    }
    if (ncaps < 1 || ncaps > 256) {
        set_reason(reason, rn,
                   "step1: aic.capabilities must contain 1..256 entries");
        goto out;
    }
    const cJSON *cons = cJSON_GetObjectItem(aic, "constraints");
    size_t ncons = 0;
    if (cons != NULL && cJSON_IsArray(cons)) {
        for (const cJSON *it = cons->child; it != NULL; it = it->next) {
            if (!jwt_cap_fields_ok(it)) {
                set_reason(reason, rn,
                           "step1: aic.constraints scheme/id missing or out of range");
                goto out;
            }
            if (jwt_cap_params_too_large(it)) {
                set_reason(reason, rn,
                           "step1: aic.constraints params exceed 512 bytes");
                goto out;
            }
            ncons++;
        }
    }
    if (ncons > 32) {
        set_reason(reason, rn,
                   "step1: aic.constraints must not exceed 32 entries");
        goto out;
    }
    {
        const cJSON *exts = cJSON_GetObjectItem(aic, "extensions");
        if (exts != NULL && !cJSON_IsNull(exts)) {
            size_t nexts = 0;
            if (!cJSON_IsObject(exts)) {
                set_reason(reason, rn,
                           "step1: aic.extensions must be an object");
                goto out;
            }
            for (const cJSON *it = exts->child; it != NULL; it = it->next)
                nexts++;
            if (nexts > 32) {
                set_reason(reason, rn,
                           "step1: aic.extensions must not exceed 32 entries");
                goto out;
            }
        }
    }

    /* ── Step 3: time checks (checkTime, no leeway) ── */
    int has_nbf = 0;
    int64_t nbf = json_int(p, "nbf", &has_nbf);
    if (has_nbf && now < nbf) {
        set_reason(reason, rn, "step3: token not yet valid (nbf)");
        goto out;
    }
    if (now > exp) {
        set_reason(reason, rn, "step3: token expired");
        goto out;
    }

    /* optional issuer / audience expectations */
    if (expect_iss != NULL && strcmp(expect_iss, iss) != 0) {
        char msg[512];
        snprintf(msg, sizeof msg, "iss mismatch: want %s got %s", expect_iss,
                 iss);
        set_reason(reason, rn, msg);
        goto out;
    }
    if (expect_aud != NULL) {
        int matched = 0;
        if (cJSON_IsArray(aud)) {
            for (const cJSON *it = aud->child; it != NULL; it = it->next) {
                if (cJSON_IsString(it) &&
                    strcmp(it->valuestring, expect_aud) == 0) {
                    matched = 1;
                    break;
                }
            }
        } else if (cJSON_IsString(aud)) {
            matched = strcmp(aud->valuestring, expect_aud) == 0;
        }
        if (!matched) {
            char msg[512];
            snprintf(msg, sizeof msg, "aud mismatch: want %s", expect_aud);
            set_reason(reason, rn, msg);
            goto out;
        }
    }

    if (!aick_validate_da(p, opts, now, reason, rn)) {
        goto out;
    }

    /* ── Step 6: PA check (representative mode) ── */
    {
        const cJSON *dm_node = cJSON_GetObjectItem(aic, "delegation_mode");
        const char *dm = cJSON_IsString(dm_node) ? dm_node->valuestring : "";
        if (strcmp(dm, "representative") == 0) {
            char preason[512] = "";
            int pa_ok = jwt_check_pa(p, opts != NULL ? opts->principal_authorization : NULL,
                                     now, opts, preason, sizeof preason);
            if (!pa_ok) {
                char msg[512];
                snprintf(msg, sizeof msg, "step6: %s", preason);
                set_reason(reason, rn, msg);
                goto out;
            }
        }
    }

    /* ── Step 7: aic.constraints evaluation ── */
    {
        char creason[384] = "";
        if (!jwt_eval_constraints(cons, opts != NULL && opts->constraint_strict,
                                  now, opts, creason, sizeof creason)) {
            char msg[512];
            snprintf(msg, sizeof msg, "step7: aic.constraints: %s", creason);
            set_reason(reason, rn, msg);
            goto out;
        }
    }

    /* ── Step 8: delegation depth (single-level only) ── */
    {
        int hd = 0, hm = 0;
        int64_t chain_depth = json_int(aic, "chain_depth", &hd);
        int64_t max_depth = json_int(aic, "max_depth", &hm);
        if (!hd) chain_depth = 0;
        if (!hm) max_depth = 0;
        if (chain_depth < 0 || chain_depth > 255) {
            set_reason(reason, rn, "step8: chain_depth out of range");
            goto out;
        }
        if (max_depth < 0 || max_depth > 255) {
            set_reason(reason, rn, "step8: max_depth out of range");
            goto out;
        }
        if (chain_depth != 0) {
            char msg[160];
            snprintf(msg, sizeof msg,
                     "step8: chain_depth %lld not supported: this revision defines single-level delegation only",
                     (long long)chain_depth);
            set_reason(reason, rn, msg);
            goto out;
        }
        if (chain_depth > max_depth) {
            char msg[128];
            snprintf(msg, sizeof msg,
                     "step8: chain_depth %lld exceeds max_depth %lld",
                     (long long)chain_depth, (long long)max_depth);
            set_reason(reason, rn, msg);
            goto out;
        }
        if (opts != NULL && opts->reject_depth_gt1 && max_depth > 1) {
            char msg[128];
            snprintf(msg, sizeof msg,
                     "step8: max_depth %lld exceeds recommended limit 1",
                     (long long)max_depth);
            set_reason(reason, rn, msg);
            goto out;
        }
    }

    /* ── Step 9: requested capability + scheme plugin ── */
    if (opts != NULL &&
        (opts->request_scheme != NULL || opts->request_id != NULL)) {
        const char *rs = opts->request_scheme != NULL ? opts->request_scheme : "";
        const char *ri = opts->request_id != NULL ? opts->request_id : "";
        if (!jwt_match_capabilities(caps, rs, ri)) {
            char msg[512];
            snprintf(msg, sizeof msg,
                     "step9: capability %s:%s not allowed by aic.capabilities",
                     rs, ri);
            set_reason(reason, rn, msg);
            goto out;
        }
        aick_jwt_request_ctx_t rctx;
        rctx.now = now;
        rctx.source_ip = opts->source_ip;
        rctx.concurrent_count = opts->concurrent_count;
        char preason[256] = "";
        int plugin_failed = 0;
        if (opts->capability_plugins != NULL) {
            jwt_plugin_slot_t *slot =
                jwt_plugin_slot(opts->capability_plugins, rs);
            if (slot == NULL) {
                char msg[256];
                snprintf(msg, sizeof msg,
                         "step9: unknown capability scheme \"%s\" (fail-closed)", rs);
                set_reason(reason, rn, msg);
                goto out;
            }
            plugin_failed = slot->fn(ri, opts->request_params, &rctx, preason,
                                     sizeof preason, slot->ud) != 0;
        } else if (opts->capability_plugin == NULL) {
            char msg[256];
            snprintf(msg, sizeof msg,
                     "step9: unknown capability scheme \"%s\" (fail-closed)", rs);
            set_reason(reason, rn, msg);
            goto out;
        } else {
            plugin_failed = opts->capability_plugin(
                rs, ri, opts->request_params, &rctx, preason, sizeof preason,
                opts->capability_plugin_ud) != 0;
        }
        if (plugin_failed) {
            char msg[512];
            if (preason[0] != '\0')
                snprintf(msg, sizeof msg,
                         "step9: scheme plugin denies %s:%s: %s", rs, ri, preason);
            else
                snprintf(msg, sizeof msg,
                         "step9: scheme plugin denies %s:%s", rs, ri);
            set_reason(reason, rn, msg);
            goto out;
        }
    }

    /* ── Step 10: token status claim ── */
    {
        const cJSON *status = cJSON_GetObjectItem(p, "status");
        if (status != NULL && !cJSON_IsNull(status)) {
            if (opts == NULL || opts->status_checker == NULL) {
                set_reason(reason, rn,
                           "step10: status claim present but no status checker configured");
                goto out;
            }
            char sreason[256] = "";
            if (opts->status_checker(status, sreason, sizeof sreason,
                                     opts->status_ud) != 0) {
                if (sreason[0] != '\0') {
                    char msg[400];
                    snprintf(msg, sizeof msg,
                             "step10: token status check failed: %s", sreason);
                    set_reason(reason, rn, msg);
                } else {
                    set_reason(reason, rn,
                               "step10: token status check failed");
                }
                goto out;
            }
        }
    }

    if (opts != NULL && opts->presenter_key != NULL) {
        char thumb[256];
        if (!jwt_pkey_jkt(opts->presenter_key, thumb, sizeof thumb)) {
            set_reason(reason, rn,
                       "cnf: cannot compute presenter thumbprint");
            goto out;
        }
        if (jkt == NULL || !cJSON_IsString(jkt) ||
            strcmp(thumb, jkt->valuestring) != 0) {
            set_reason(reason, rn,
                       "cnf: presenter key does not match token cnf.jkt (token theft)");
            goto out;
        }
    } else if (opts != NULL && !opts->allow_unconstrained_bearer) {
        set_reason(reason, rn,
                   "cnf proof-of-possession required: no presenter key/proof supplied (set AllowUnconstrainedBearer only for explicitly configured unconstrained bearer mode)");
        goto out;
    }

    if (opts != NULL && opts->check_outer_jti &&
        (opts->jti_check != NULL || opts->nonce_check != NULL)) {
        if (jti == NULL || jti[0] == '\0') {
            set_reason(reason, rn,
                       "jwt: jti required for replay protection");
            goto out;
        }
        aick_jwt_nonce_check_fn jcb = opts->jti_check != NULL
                                          ? opts->jti_check : opts->nonce_check;
        void *jud = opts->jti_check != NULL ? opts->jti_ud : opts->nonce_ud;
        char nreason[256] = "";
        if (jcb(jti, nreason, sizeof nreason, jud) != 0) {
            char msg[512];
            if (nreason[0] != '\0')
                snprintf(msg, sizeof msg, "jwt: token replay detected: %s",
                         nreason);
            else
                snprintf(msg, sizeof msg, "jwt: token replay detected");
            set_reason(reason, rn, msg);
            goto out;
        }
    }

    rc = CLC_OK;
    *header_out = h;
    h = NULL;
    *payload_out = p;
    p = NULL;

out:
    aick_jws_clear(&jms);
    free(hb);
    free(pb);
    cJSON_Delete(h);
    cJSON_Delete(p);
    return rc;
}

int aick_bearer_verify(const char *token, EVP_PKEY *pubkey,
                       const char *expect_iss, const char *expect_aud,
                       int64_t now, cJSON **header_out, cJSON **payload_out,
                       char *reason, size_t rn) {
    return aick_bearer_verify_ex(token, pubkey, expect_iss, expect_aud, now,
                                 NULL, header_out, payload_out, reason, rn);
}
#endif /* AICK_HAVE_OPENSSL */