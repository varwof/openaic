/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

#include "aick_jwk.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>

#include "aick.h"
#include "aick_digest.h"

static const char *jwk_str(const cJSON *o, const char *k) {
    const cJSON *v = cJSON_GetObjectItem(o, k);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

static EVP_PKEY *jwk_ec(const cJSON *jwk) {
    const char *crv = jwk_str(jwk, "crv");
    const char *xs = jwk_str(jwk, "x");
    const char *ys = jwk_str(jwk, "y");
    if (crv == NULL || xs == NULL || ys == NULL)
        return NULL;
    const char *group = NULL;
    size_t coord = 0;
    if (strcmp(crv, "P-256") == 0) { group = "prime256v1"; coord = 32; }
    else if (strcmp(crv, "P-384") == 0) { group = "secp384r1"; coord = 48; }
    else if (strcmp(crv, "P-521") == 0) { group = "secp521r1"; coord = 66; }
    else return NULL;
    unsigned char *x = NULL, *y = NULL;
    size_t xl = 0, yl = 0;
    if (aick_b64u_decode(xs, strlen(xs), &x, &xl) != 0 ||
        aick_b64u_decode(ys, strlen(ys), &y, &yl) != 0 ||
        xl > coord || yl > coord) {
        free(x); free(y);
        return NULL;
    }
    unsigned char *pt = malloc(1 + 2 * coord);
    if (pt == NULL) { free(x); free(y); return NULL; }
    pt[0] = 0x04;
    memset(pt + 1, 0, 2 * coord);
    memcpy(pt + 1 + (coord - xl), x, xl);
    memcpy(pt + 1 + coord + (coord - yl), y, yl);
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM *params = NULL;
    if (bld != NULL &&
        OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                        group, 0) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                         pt, 1 + 2 * coord) == 1 &&
        (params = OSSL_PARAM_BLD_to_param(bld)) != NULL &&
        (ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) != NULL &&
        EVP_PKEY_fromdata_init(ctx) == 1 &&
        EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1) {
        /* pkey set */
    } else {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    free(pt);
    free(x);
    free(y);
    return pkey;
}

static EVP_PKEY *jwk_rsa(const cJSON *jwk) {
    const char *ns = jwk_str(jwk, "n");
    const char *es = jwk_str(jwk, "e");
    if (ns == NULL || es == NULL)
        return NULL;
    unsigned char *nraw = NULL, *eraw = NULL;
    size_t nl = 0, el = 0;
    if (aick_b64u_decode(ns, strlen(ns), &nraw, &nl) != 0 ||
        aick_b64u_decode(es, strlen(es), &eraw, &el) != 0) {
        free(nraw); free(eraw);
        return NULL;
    }
    BIGNUM *n = BN_bin2bn(nraw, (int)nl, NULL);
    BIGNUM *e = BN_bin2bn(eraw, (int)el, NULL);
    free(nraw); free(eraw);
    if (n == NULL || e == NULL) {
        BN_free(n); BN_free(e);
        return NULL;
    }
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM *params = NULL;
    if (bld != NULL &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) == 1 &&
        (params = OSSL_PARAM_BLD_to_param(bld)) != NULL &&
        (ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)) != NULL &&
        EVP_PKEY_fromdata_init(ctx) == 1 &&
        EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1) {
        /* pkey set */
    } else {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(n);
    BN_free(e);
    return pkey;
}

static EVP_PKEY *jwk_okp(const cJSON *jwk) {
    const char *crv = jwk_str(jwk, "crv");
    const char *xs = jwk_str(jwk, "x");
    if (crv == NULL || xs == NULL || strcmp(crv, "Ed25519") != 0)
        return NULL;
    unsigned char *raw = NULL;
    size_t len = 0;
    if (aick_b64u_decode(xs, strlen(xs), &raw, &len) != 0)
        return NULL;
    EVP_PKEY *pkey = NULL;
    if (len == 32)
        pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, raw, len);
    free(raw);
    return pkey;
}

static EVP_PKEY *jwk_akp(const cJSON *jwk) {
    const char *alg = jwk_str(jwk, "alg");
    const char *pubs = jwk_str(jwk, "pub");
    if (alg == NULL || pubs == NULL)
        return NULL;
    int type = 0;
    size_t want = 0;
    if (strcmp(alg, "ML-DSA-44") == 0) {
        type = EVP_PKEY_ML_DSA_44; want = 1312;
    } else if (strcmp(alg, "ML-DSA-65") == 0) {
        type = EVP_PKEY_ML_DSA_65; want = 1952;
    } else if (strcmp(alg, "ML-DSA-87") == 0) {
        type = EVP_PKEY_ML_DSA_87; want = 2592;
    } else {
        return NULL;
    }
    unsigned char *raw = NULL;
    size_t len = 0;
    if (aick_b64u_decode(pubs, strlen(pubs), &raw, &len) != 0)
        return NULL;
    EVP_PKEY *pkey = NULL;
    if (len == want)
        pkey = EVP_PKEY_new_raw_public_key(type, NULL, raw, len);
    free(raw);
    return pkey;
}

EVP_PKEY *aick_jwk_to_pkey(const cJSON *jwk) {
    if (jwk == NULL || !cJSON_IsObject(jwk))
        return NULL;
    const char *kty = jwk_str(jwk, "kty");
    if (kty == NULL)
        return NULL;
    if (strcmp(kty, "EC") == 0) return jwk_ec(jwk);
    if (strcmp(kty, "RSA") == 0) return jwk_rsa(jwk);
    if (strcmp(kty, "OKP") == 0) return jwk_okp(jwk);
    if (strcmp(kty, "AKP") == 0) return jwk_akp(jwk);
    return NULL;
}

EVP_PKEY *aick_jwks_find_key(const cJSON *jwks, const char *kid) {
    if (jwks == NULL || !cJSON_IsObject(jwks) || kid == NULL || kid[0] == '\0')
        return NULL;
    const cJSON *keys = cJSON_GetObjectItem(jwks, "keys");
    if (cJSON_IsArray(keys)) {
        for (const cJSON *k = keys->child; k != NULL; k = k->next) {
            if (!cJSON_IsObject(k))
                continue;
            const char *kk = jwk_str(k, "kid");
            if (kk != NULL && strcmp(kk, kid) == 0)
                return aick_jwk_to_pkey(k);
        }
        return NULL;
    }
    if (cJSON_GetObjectItem(jwks, "kty") != NULL) {
        const char *kk = jwk_str(jwks, "kid");
        if (kk == NULL || strcmp(kk, kid) == 0)
            return aick_jwk_to_pkey(jwks);
    }
    return NULL;
}

static int jwk_b64u(const unsigned char *p, size_t n, char *out, size_t cap) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    if (cap == 0) return -1;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)p[i] << 16;
        if (i + 1 < n) v |= (unsigned)p[i + 1] << 8;
        if (i + 2 < n) v |= p[i + 2];
        size_t keep = i + 3 <= n ? 4 : (n - i) + 1;
        for (size_t k = 0; k < keep; k++) {
            if (o + 1 >= cap) return -1;
            out[o++] = tbl[(v >> (18 - 6 * k)) & 0x3f];
        }
    }
    out[o] = '\0';
    return 0;
}

static int jwk_b64u_bn(const BIGNUM *bn, int fixed, char *out, size_t cap) {
    int n = fixed > 0 ? fixed : BN_num_bytes(bn);
    if (bn == NULL || n <= 0) return -1;
    unsigned char *buf = malloc((size_t)n);
    if (buf == NULL) return -1;
    int got = fixed > 0 ? BN_bn2binpad(bn, buf, fixed)
                        : BN_bn2bin(bn, buf);
    int rc = got > 0 ? jwk_b64u(buf, (size_t)got, out, cap) : -1;
    free(buf);
    return rc;
}

static const EVP_MD *jwk_md(const char *hash_alg) {
    if (hash_alg == NULL) return EVP_sha256();
    if (strcmp(hash_alg, "sha-256") == 0) return EVP_sha256();
    if (strcmp(hash_alg, "sha-384") == 0) return EVP_sha384();
    if (strcmp(hash_alg, "sha-512") == 0) return EVP_sha512();
    if (strcmp(hash_alg, "sha3-256") == 0) return EVP_sha3_256();
    if (strcmp(hash_alg, "sha3-384") == 0) return EVP_sha3_384();
    if (strcmp(hash_alg, "sha3-512") == 0) return EVP_sha3_512();
    return NULL;
}

cJSON *aick_pkey_to_jwk(EVP_PKEY *key, char *reason, size_t rn) {
    if (key == NULL) {
        if (reason && rn) snprintf(reason, rn, "unsupported public key type");
        return NULL;
    }
    cJSON *o = cJSON_CreateObject();
    if (o == NULL) return NULL;
    if (EVP_PKEY_is_a(key, "EC")) {
        char g[64] = {0};
        size_t gl = 0;
        if (EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME,
                                           g, sizeof g, &gl) != 1) {
            cJSON_Delete(o); return NULL;
        }
        const char *crv;
        int coord;
        if (strcmp(g, "prime256v1") == 0 || strcmp(g, "P-256") == 0) { crv = "P-256"; coord = 32; }
        else if (strcmp(g, "secp384r1") == 0 || strcmp(g, "P-384") == 0) { crv = "P-384"; coord = 48; }
        else if (strcmp(g, "secp521r1") == 0 || strcmp(g, "P-521") == 0) { crv = "P-521"; coord = 66; }
        else { cJSON_Delete(o); if (reason && rn) snprintf(reason, rn, "unsupported curve"); return NULL; }
        BIGNUM *x = NULL, *y = NULL;
        char xb[160], yb[160];
        if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &x) != 1 ||
            EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &y) != 1 ||
            jwk_b64u_bn(x, coord, xb, sizeof xb) != 0 ||
            jwk_b64u_bn(y, coord, yb, sizeof yb) != 0) {
            BN_free(x); BN_free(y); cJSON_Delete(o);
            if (reason && rn) snprintf(reason, rn, "unsupported public key type");
            return NULL;
        }
        BN_free(x); BN_free(y);
        cJSON_AddStringToObject(o, "kty", "EC");
        cJSON_AddStringToObject(o, "crv", crv);
        cJSON_AddStringToObject(o, "x", xb);
        cJSON_AddStringToObject(o, "y", yb);
        return o;
    }
    if (EVP_PKEY_is_a(key, "RSA") || EVP_PKEY_is_a(key, "RSA-PSS")) {
        BIGNUM *n = NULL, *e = NULL;
        char nb[2048], eb[128];
        if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n) != 1 ||
            EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e) != 1 ||
            jwk_b64u_bn(n, 0, nb, sizeof nb) != 0 ||
            jwk_b64u_bn(e, 0, eb, sizeof eb) != 0) {
            BN_free(n); BN_free(e); cJSON_Delete(o);
            if (reason && rn) snprintf(reason, rn, "unsupported public key type");
            return NULL;
        }
        BN_free(n); BN_free(e);
        cJSON_AddStringToObject(o, "kty", "RSA");
        cJSON_AddStringToObject(o, "n", nb);
        cJSON_AddStringToObject(o, "e", eb);
        return o;
    }
    if (EVP_PKEY_is_a(key, "ED25519")) {
        unsigned char raw[32];
        size_t len = sizeof raw;
        char xb[96];
        if (EVP_PKEY_get_raw_public_key(key, raw, &len) != 1 ||
            jwk_b64u(raw, len, xb, sizeof xb) != 0) {
            cJSON_Delete(o);
            if (reason && rn) snprintf(reason, rn, "unsupported public key type");
            return NULL;
        }
        cJSON_AddStringToObject(o, "kty", "OKP");
        cJSON_AddStringToObject(o, "crv", "Ed25519");
        cJSON_AddStringToObject(o, "x", xb);
        return o;
    }
    const char *alg = NULL;
    if (EVP_PKEY_is_a(key, "ML-DSA-44")) alg = "ML-DSA-44";
    else if (EVP_PKEY_is_a(key, "ML-DSA-65")) alg = "ML-DSA-65";
    else if (EVP_PKEY_is_a(key, "ML-DSA-87")) alg = "ML-DSA-87";
    if (alg == NULL) {
        cJSON_Delete(o);
        if (reason && rn) snprintf(reason, rn, "unsupported public key type");
        return NULL;
    }
    unsigned char raw[4096];
    size_t len = sizeof raw;
    char pb[6000];
    if (EVP_PKEY_get_raw_public_key(key, raw, &len) != 1 ||
        jwk_b64u(raw, len, pb, sizeof pb) != 0) {
        cJSON_Delete(o);
        if (reason && rn) snprintf(reason, rn, "unsupported public key type");
        return NULL;
    }
    cJSON_AddStringToObject(o, "kty", "AKP");
    cJSON_AddStringToObject(o, "alg", alg);
    cJSON_AddStringToObject(o, "pub", pb);
    return o;
}

int aick_jwk_thumbprint(const cJSON *jwk, char *out, size_t cap) {
    if (jwk == NULL || !cJSON_IsObject(jwk) || out == NULL) return -1;
    const char *kty = jwk_str(jwk, "kty");
    if (kty == NULL) return -1;
    const char *a = NULL, *b = NULL, *c = NULL;
    if (strcmp(kty, "EC") == 0) {
        a = jwk_str(jwk, "crv"); b = jwk_str(jwk, "x"); c = jwk_str(jwk, "y");
        if (!a || !b || !c) return -1;
    } else if (strcmp(kty, "RSA") == 0) {
        a = jwk_str(jwk, "e"); b = jwk_str(jwk, "n");
        if (!a || !b) return -1;
    } else if (strcmp(kty, "OKP") == 0) {
        a = jwk_str(jwk, "crv"); b = jwk_str(jwk, "x");
        if (!a || !b) return -1;
    } else if (strcmp(kty, "AKP") == 0) {
        a = jwk_str(jwk, "alg"); b = jwk_str(jwk, "pub");
        if (!a || !b) return -1;
    } else return -1;
    char canon[8192];
    int n;
    if (strcmp(kty, "EC") == 0)
        n = snprintf(canon, sizeof canon, "{\"crv\":\"%s\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}", a, b, c);
    else if (strcmp(kty, "RSA") == 0)
        n = snprintf(canon, sizeof canon, "{\"e\":\"%s\",\"kty\":\"RSA\",\"n\":\"%s\"}", a, b);
    else if (strcmp(kty, "OKP") == 0)
        n = snprintf(canon, sizeof canon, "{\"crv\":\"%s\",\"kty\":\"OKP\",\"x\":\"%s\"}", a, b);
    else
        n = snprintf(canon, sizeof canon, "{\"alg\":\"%s\",\"kty\":\"AKP\",\"pub\":\"%s\"}", a, b);
    if (n < 0 || (size_t)n >= sizeof canon) return -1;
    unsigned char dig[32];
    unsigned int dl = 0;
    if (EVP_Digest(canon, (size_t)n, dig, &dl, EVP_sha256(), NULL) != 1) return -1;
    return jwk_b64u(dig, dl, out, cap);
}

int aick_pkey_key_hash(EVP_PKEY *key, const char *hash_alg, char *out, size_t cap) {
    if (key == NULL || out == NULL) return -1;
    if (hash_alg != NULL && strcmp(hash_alg, "jkt") == 0) {
        cJSON *j = aick_pkey_to_jwk(key, NULL, 0);
        if (j == NULL) return -1;
        int rc = aick_jwk_thumbprint(j, out, cap);
        cJSON_Delete(j);
        return rc;
    }
    unsigned char *der = NULL;
    int len = i2d_PUBKEY(key, &der);
    if (len <= 0) return -1;
    int rc = aick_spki_hash(der, (size_t)len, hash_alg, out, cap);
    OPENSSL_free(der);
    return rc;
}

int aick_spki_hash(const unsigned char *spki, size_t len, const char *hash_alg,
                   char *out, size_t cap) {
    const EVP_MD *md = jwk_md(hash_alg);
    if (spki == NULL || md == NULL || out == NULL) return -1;
    unsigned char dig[EVP_MAX_MD_SIZE];
    unsigned int dl = 0;
    if (EVP_Digest(spki, len, dig, &dl, md, NULL) != 1) return -1;
    return jwk_b64u(dig, dl, out, cap);
}

int aick_cert_key_hash(X509 *cert, const char *hash_alg, char *out, size_t cap) {
    if (cert == NULL || out == NULL) return -1;
    if (hash_alg != NULL && strcmp(hash_alg, "jkt") == 0) {
        EVP_PKEY *pk = X509_get_pubkey(cert);
        if (pk == NULL) return -1;
        int rc = aick_pkey_key_hash(pk, "jkt", out, cap);
        EVP_PKEY_free(pk);
        return rc;
    }
    X509_PUBKEY *spk = X509_get_X509_PUBKEY(cert);
    unsigned char *der = NULL;
    int len = spk != NULL ? i2d_X509_PUBKEY(spk, &der) : -1;
    if (len <= 0) return -1;
    int rc = aick_spki_hash(der, (size_t)len, hash_alg, out, cap);
    OPENSSL_free(der);
    return rc;
}

static const char *jwk_composite_name(const ASN1_OBJECT *obj) {
    static const struct { const char *oid; const char *name; } map[] = {
        {"1.3.6.1.5.5.7.6.37", "id-MLDSA44-RSA2048-PSS-SHA256"},
        {"1.3.6.1.5.5.7.6.38", "id-MLDSA44-RSA2048-PKCS15-SHA256"},
        {"1.3.6.1.5.5.7.6.39", "id-MLDSA44-Ed25519-SHA512"},
        {"1.3.6.1.5.5.7.6.40", "id-MLDSA44-ECDSA-P256-SHA256"},
        {"1.3.6.1.5.5.7.6.41", "id-MLDSA65-RSA3072-PSS-SHA512"},
        {"1.3.6.1.5.5.7.6.42", "id-MLDSA65-RSA3072-PKCS15-SHA512"},
        {"1.3.6.1.5.5.7.6.43", "id-MLDSA65-RSA4096-PSS-SHA512"},
        {"1.3.6.1.5.5.7.6.44", "id-MLDSA65-RSA4096-PKCS15-SHA512"},
        {"1.3.6.1.5.5.7.6.45", "id-MLDSA65-ECDSA-P256-SHA512"},
        {"1.3.6.1.5.5.7.6.46", "id-MLDSA65-ECDSA-P384-SHA512"},
        {"1.3.6.1.5.5.7.6.47", "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512"},
        {"1.3.6.1.5.5.7.6.48", "id-MLDSA65-Ed25519-SHA512"},
        {"1.3.6.1.5.5.7.6.49", "id-MLDSA87-ECDSA-P384-SHA512"},
        {"1.3.6.1.5.5.7.6.50", "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512"},
        {"1.3.6.1.5.5.7.6.51", "id-MLDSA87-Ed448-SHAKE256"},
        {"1.3.6.1.5.5.7.6.52", "id-MLDSA87-RSA3072-PSS-SHA512"},
        {"1.3.6.1.5.5.7.6.53", "id-MLDSA87-RSA4096-PSS-SHA512"},
        {"1.3.6.1.5.5.7.6.54", "id-MLDSA87-ECDSA-P521-SHA512"},
    };
    if (obj == NULL) return NULL;
    char oid[80];
    if (OBJ_obj2txt(oid, sizeof oid, obj, 1) <= 0) return NULL;
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
        if (strcmp(oid, map[i].oid) == 0) return map[i].name;
    return NULL;
}

int aick_cert_to_jwk(X509 *cert, cJSON **out, char *reason, size_t rn) {
    if (out) *out = NULL;
    if (cert == NULL) {
        if (reason && rn) snprintf(reason, rn, "cert = nil for CertToJWK");
        return -1;
    }
    EVP_PKEY *pk = X509_get_pubkey(cert);
    cJSON *j = NULL;
    if (pk != NULL) {
        j = aick_pkey_to_jwk(pk, reason, rn);
        EVP_PKEY_free(pk);
    }
    if (j == NULL) {
        /* Composite ML-DSA SPKIs cannot be decoded by OpenSSL 3.5 into an
         * EVP_PKEY; expose it as an AKP JWK carrying the raw composite key. */
        X509_PUBKEY *xp = X509_get_X509_PUBKEY(cert);
        ASN1_OBJECT *obj = NULL;
        const unsigned char *pkey = NULL;
        int pkeylen = 0;
        const char *cname = NULL;
        if (xp != NULL &&
            X509_PUBKEY_get0_param(&obj, &pkey, &pkeylen, NULL, xp) == 1) {
            cname = jwk_composite_name(obj);
        }
        if (cname == NULL || pkey == NULL || pkeylen <= 0) {
            if (reason && rn) snprintf(reason, rn, "cert public key is nil");
            return -1;
        }
        char pb[8192];
        if (jwk_b64u(pkey, (size_t)pkeylen, pb, sizeof pb) != 0) {
            if (reason && rn) snprintf(reason, rn, "composite public key too large");
            return -1;
        }
        j = cJSON_CreateObject();
        if (j == NULL) return -1;
        cJSON_AddStringToObject(j, "kty", "AKP");
        cJSON_AddStringToObject(j, "alg", cname);
        cJSON_AddStringToObject(j, "pub", pb);
    }
    char kid[256];
    if (aick_cert_key_hash(cert, "sha-256", kid, sizeof kid) != 0) {
        cJSON_Delete(j);
        if (reason && rn) snprintf(reason, rn, "SPKIHash: failed");
        return -1;
    }
    cJSON_AddStringToObject(j, "kid", kid);
    cJSON_AddStringToObject(j, "use", "sig");
    unsigned char *der = NULL;
    int derlen = i2d_X509(cert, &der);
    if (derlen > 0) {
        char *x5c = NULL;
        if (aick_b64std_encode(der, (size_t)derlen, &x5c) == 0) {
            cJSON *arr = cJSON_AddArrayToObject(j, "x5c");
            cJSON_AddItemToArray(arr, cJSON_CreateString(x5c));
            free(x5c);
        }
        unsigned char dig[32];
        unsigned int dl = 0;
        char x5t[128];
        if (EVP_Digest(der, (size_t)derlen, dig, &dl, EVP_sha256(), NULL) == 1 &&
            jwk_b64u(dig, dl, x5t, sizeof x5t) == 0)
            cJSON_AddStringToObject(j, "x5t", x5t);
        OPENSSL_free(der);
    }
    *out = j;
    return 0;
}

int aick_cert_to_jwks_json(X509 **certs, size_t n, char **out,
                           char *reason, size_t rn) {
    if (out == NULL) return -1;
    *out = NULL;
    cJSON *root = cJSON_CreateObject();
    if (root == NULL) return -1;
    cJSON *keys = cJSON_AddArrayToObject(root, "keys");
    char **seen = NULL;
    size_t nseen = 0;
    for (size_t i = 0; i < n; i++) {
        if (certs == NULL || certs[i] == NULL) continue;
        cJSON *j = NULL;
        if (aick_cert_to_jwk(certs[i], &j, reason, rn) != 0) {
            for (size_t k = 0; k < nseen; k++) free(seen[k]);
            free(seen); cJSON_Delete(root); return -1;
        }
        const char *kid = jwk_str(j, "kid");
        int dup = 0;
        for (size_t k = 0; k < nseen; k++)
            if (kid && strcmp(seen[k], kid) == 0) { dup = 1; break; }
        if (dup) { cJSON_Delete(j); continue; }
        char **ns = realloc(seen, (nseen + 1) * sizeof *ns);
        if (ns == NULL) {
            cJSON_Delete(j);
            for (size_t k = 0; k < nseen; k++) free(seen[k]);
            free(seen); cJSON_Delete(root);
            if (reason && rn) snprintf(reason, rn, "out of memory");
            return -1;
        }
        seen = ns;
        seen[nseen++] = strdup(kid != NULL ? kid : "");
        cJSON_AddItemToArray(keys, j);
    }
    for (size_t k = 0; k < nseen; k++) free(seen[k]);
    free(seen);
    char *s = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (s == NULL) return -1;
    *out = strdup(s);
    cJSON_free(s);
    return *out != NULL ? 0 : -1;
}

int aick_jose_alg_for_pkey(EVP_PKEY *key, char *out, size_t cap) {
    if (key == NULL || out == NULL) return -1;
    if (EVP_PKEY_is_a(key, "EC")) {
        char g[64] = {0};
        size_t gl = 0;
        if (EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME,
                                           g, sizeof g, &gl) != 1) return -1;
        if (strcmp(g, "prime256v1") == 0 || strcmp(g, "P-256") == 0) snprintf(out, cap, "ES256");
        else if (strcmp(g, "secp384r1") == 0 || strcmp(g, "P-384") == 0) snprintf(out, cap, "ES384");
        else if (strcmp(g, "secp521r1") == 0 || strcmp(g, "P-521") == 0) snprintf(out, cap, "ES512");
        else return -1;
        return 0;
    }
    if (EVP_PKEY_is_a(key, "RSA") || EVP_PKEY_is_a(key, "RSA-PSS")) {
        snprintf(out, cap, "%s", EVP_PKEY_get_bits(key) >= 3072 ? "PS256" : "RS256");
        return 0;
    }
    if (EVP_PKEY_is_a(key, "ED25519")) { snprintf(out, cap, "EdDSA"); return 0; }
    if (EVP_PKEY_is_a(key, "ML-DSA-44")) { snprintf(out, cap, "ML-DSA-44"); return 0; }
    if (EVP_PKEY_is_a(key, "ML-DSA-65")) { snprintf(out, cap, "ML-DSA-65"); return 0; }
    if (EVP_PKEY_is_a(key, "ML-DSA-87")) { snprintf(out, cap, "ML-DSA-87"); return 0; }
    return -1;
}

int aick_jose_alg_for_spki(const unsigned char *spki, size_t len,
                           char *out, size_t cap) {
    if (spki == NULL) return -1;
    const unsigned char *p = spki;
    EVP_PKEY *pk = d2i_PUBKEY(NULL, &p, (long)len);
    if (pk == NULL) return -1;
    int rc = aick_jose_alg_for_pkey(pk, out, cap);
    EVP_PKEY_free(pk);
    return rc;
}

static EVP_PKEY *jwk_binding_match(const cJSON *jwk, const char *hash_alg,
                                   const char *key_hash) {
    if (jwk == NULL || !cJSON_IsObject(jwk) || key_hash == NULL) return NULL;
    if (hash_alg == NULL || hash_alg[0] == '\0') hash_alg = "sha-256";
    if (strcmp(hash_alg, "jkt") == 0) {
        char thumb[256];
        if (aick_jwk_thumbprint(jwk, thumb, sizeof thumb) == 0 &&
            strcmp(thumb, key_hash) == 0)
            return aick_jwk_to_pkey(jwk);
        return NULL;
    }
    const cJSON *x5c = cJSON_GetObjectItem(jwk, "x5c");
    if (cJSON_IsArray(x5c) && cJSON_IsString(x5c->child) &&
        x5c->child->valuestring != NULL) {
        unsigned char *der = NULL;
        size_t dl = 0;
        if (aick_b64std_decode(x5c->child->valuestring,
                               strlen(x5c->child->valuestring),
                               &der, &dl) == 0) {
            const unsigned char *p = der;
            X509 *cert = d2i_X509(NULL, &p, (long)dl);
            free(der);
            if (cert != NULL) {
                char h[256];
                int ok = aick_cert_key_hash(cert, hash_alg, h, sizeof h) == 0 &&
                         strcmp(h, key_hash) == 0;
                EVP_PKEY *pk = ok ? X509_get_pubkey(cert) : NULL;
                X509_free(cert);
                if (ok) return pk;
            }
        }
    }
    EVP_PKEY *pk = aick_jwk_to_pkey(jwk);
    if (pk == NULL) return NULL;
    char h[256];
    if (aick_pkey_key_hash(pk, hash_alg, h, sizeof h) == 0 &&
        strcmp(h, key_hash) == 0)
        return pk;
    EVP_PKEY_free(pk);
    return NULL;
}

struct aick_principal_material {
    X509 **certs;
    size_t ncert;
    cJSON **jwks;
    size_t njwk;
};

aick_principal_material_t *aick_principal_material_new(void) {
    return calloc(1, sizeof(aick_principal_material_t));
}

void aick_principal_material_free(aick_principal_material_t *m) {
    if (m == NULL) return;
    for (size_t i = 0; i < m->ncert; i++) X509_free(m->certs[i]);
    free(m->certs);
    for (size_t i = 0; i < m->njwk; i++) cJSON_Delete(m->jwks[i]);
    free(m->jwks);
    free(m);
}

int aick_principal_material_add_cert(aick_principal_material_t *m, X509 *cert) {
    if (m == NULL || cert == NULL) return -1;
    X509 **nc = realloc(m->certs, (m->ncert + 1) * sizeof *nc);
    if (nc == NULL) return -1;
    m->certs = nc;
    if (X509_up_ref(cert) != 1) return -1;
    m->certs[m->ncert++] = cert;
    return 0;
}

int aick_principal_material_add_jwk(aick_principal_material_t *m,
                                    const cJSON *jwk) {
    if (m == NULL || jwk == NULL) return -1;
    cJSON **nj = realloc(m->jwks, (m->njwk + 1) * sizeof *nj);
    if (nj == NULL) return -1;
    m->jwks = nj;
    m->jwks[m->njwk] = cJSON_Duplicate(jwk, 1);
    if (m->jwks[m->njwk] == NULL) return -1;
    m->njwk++;
    return 0;
}

EVP_PKEY *aick_principal_material_lookup_by_binding(
    const aick_principal_material_t *m, const char *hash_alg,
    const char *key_hash) {
    if (m == NULL || key_hash == NULL) return NULL;
    if (hash_alg != NULL && strcmp(hash_alg, "jkt") == 0) {
        for (size_t i = 0; i < m->njwk; i++) {
            EVP_PKEY *pk = jwk_binding_match(m->jwks[i], "jkt", key_hash);
            if (pk != NULL) return pk;
        }
        return NULL;
    }
    const char *alg = (hash_alg != NULL && hash_alg[0] != '\0')
                          ? hash_alg : "sha-256";
    for (size_t i = 0; i < m->ncert; i++) {
        char h[256];
        if (aick_cert_key_hash(m->certs[i], alg, h, sizeof h) == 0 &&
            strcmp(h, key_hash) == 0)
            return X509_get_pubkey(m->certs[i]);
    }
    return NULL;
}

EVP_PKEY *aick_jwks_find_by_binding(const cJSON *jwks, const char *hash_alg,
                                    const char *key_hash) {
    if (jwks == NULL || !cJSON_IsObject(jwks) || key_hash == NULL) return NULL;
    const cJSON *keys = cJSON_GetObjectItem(jwks, "keys");
    if (cJSON_IsArray(keys)) {
        for (const cJSON *k = keys->child; k != NULL; k = k->next) {
            EVP_PKEY *pk = jwk_binding_match(k, hash_alg, key_hash);
            if (pk != NULL) return pk;
        }
        return NULL;
    }
    return cJSON_GetObjectItem(jwks, "kty") != NULL
               ? jwk_binding_match(jwks, hash_alg, key_hash) : NULL;
}
