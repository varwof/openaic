/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * aic_verify.c — AIC semantic verification hooks (openaic patch, libcrypto).
 *
 * See aic_verify.h for the contract. DA signature verification mirrors the
 * Go reference implementation (github.com/varwof/core
 * internal/ca/delegation_auth_verify.go) and the TBS reconstruction mirrors
 * github.com/varwof/types DelegationAuthTBS field order/tags.
 */

#include <string.h>
#include <stdint.h>
#include <time.h>
#include <openssl/asn1.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>

#include "x509_local.h"
#include "v3_aic.h"
#include "aic_verify.h"

/*
 * ── DelegationAuthTBS reconstruction ──────────────────────────────────────
 *
 * Mirrors types.DelegationAuthTBS exactly (order + tags). DA version 2
 * (v0.6.0) appends a trailing agentKeyBinding [1] EXPLICIT binding the
 * delegation to the agent's SPKI (keyHash = SHA-256(SPKI)):
 *   SEQUENCE {
 *     version                  INTEGER DEFAULT 1,
 *     agentId                  UTF8String,
 *     principalUid             SEQUENCE { ... },
 *     reason                   SEQUENCE { reasonCode UTF8String, description UTF8String },
 *     capabilities             SEQUENCE OF Capability,
 *     delegationMode           INTEGER DEFAULT 0,
 *     authorizationConstraints [0] EXPLICIT SEQUENCE OF Capability OPTIONAL,
 *     requestedLifetime        INTEGER DEFAULT 0,
 *     timestamp                GeneralizedTime,
 *     nonce                    OCTET STRING,
 *     agentKeyBinding          [1] EXPLICIT SEQUENCE {
 *                                keyHash  OCTET STRING (SIZE(1..64)),
 *                                hashAlgo [0] EXPLICIT AlgorithmIdentifier OPTIONAL
 *                              } OPTIONAL
 *   }
 */

typedef struct AIC_DATBS_st {
    ASN1_INTEGER *version;
    ASN1_UTF8STRING *agentId;
    AIC_PRINCIPALUID *principalUid;
    AIC_REASON *reason;
    STACK_OF(AIC_CAPABILITY) *capabilities;
    ASN1_INTEGER *delegationMode;
    STACK_OF(AIC_CAPABILITY) *authorizationConstraints;
    ASN1_INTEGER *requestedLifetime;
    ASN1_GENERALIZEDTIME *timestamp;
    ASN1_OCTET_STRING *nonce;
    AIC_AGENTKEYBINDING *agentKeyBinding;
} AIC_DATBS;

ASN1_SEQUENCE(AIC_DATBS) = {
    ASN1_SIMPLE(AIC_DATBS, version, ASN1_INTEGER),
    ASN1_SIMPLE(AIC_DATBS, agentId, ASN1_UTF8STRING),
    ASN1_SIMPLE(AIC_DATBS, principalUid, AIC_PRINCIPALUID),
    ASN1_SIMPLE(AIC_DATBS, reason, AIC_REASON),
    ASN1_SEQUENCE_OF(AIC_DATBS, capabilities, AIC_CAPABILITY),
    ASN1_SIMPLE(AIC_DATBS, delegationMode, ASN1_INTEGER),
    ASN1_EXP_SEQUENCE_OF_OPT(AIC_DATBS, authorizationConstraints,
                             AIC_CAPABILITY, 0),
    ASN1_SIMPLE(AIC_DATBS, requestedLifetime, ASN1_INTEGER),
    ASN1_SIMPLE(AIC_DATBS, timestamp, ASN1_GENERALIZEDTIME),
    ASN1_SIMPLE(AIC_DATBS, nonce, ASN1_OCTET_STRING),
    ASN1_EXP_OPT(AIC_DATBS, agentKeyBinding, AIC_AGENTKEYBINDING, 1)
} static_ASN1_SEQUENCE_END(AIC_DATBS)

DECLARE_ASN1_FUNCTIONS(AIC_DATBS)
IMPLEMENT_ASN1_FUNCTIONS(AIC_DATBS)

static AIC_DATBS *aic_build_tbs(const AIC *aic,
                                const AIC_DELEGATIONAUTH *da,
                                int da_version,
                                const unsigned char *agentSPKI,
                                size_t agentSPKILen)
{
    AIC_DATBS *tbs = AIC_DATBS_new();
    int i;
    if (tbs == NULL)
        return NULL;
    if (da_version != 1 && da_version != 2)
        goto err;
    /* The TBS version is explicit (matches Go: version is always emitted).
     * DA v2 differs from v1 only in the version value and the trailing
     * AgentKeyBinding. */
    if (!ASN1_INTEGER_set(tbs->version, da_version))
        goto err;
    if (aic->agentId != NULL && !ASN1_STRING_copy(tbs->agentId, aic->agentId))
        goto err;
    if (aic->principalUid != NULL) {
        AIC_PRINCIPALUID_free(tbs->principalUid);
        tbs->principalUid = ASN1_item_dup(ASN1_ITEM_rptr(AIC_PRINCIPALUID),
                                          aic->principalUid);
        if (tbs->principalUid == NULL)
            goto err;
    }
    if (da->reason != NULL) {
        AIC_REASON_free(tbs->reason);
        tbs->reason = ASN1_item_dup(ASN1_ITEM_rptr(AIC_REASON), da->reason);
        if (tbs->reason == NULL)
            goto err;
    }
    if (aic->capabilities != NULL) {
        sk_AIC_CAPABILITY_free(tbs->capabilities);
        tbs->capabilities = sk_AIC_CAPABILITY_new_reserve(NULL,
                               sk_AIC_CAPABILITY_num(aic->capabilities));
        if (tbs->capabilities == NULL)
            goto err;
        for (i = 0; i < sk_AIC_CAPABILITY_num(aic->capabilities); i++) {
            AIC_CAPABILITY *c = sk_AIC_CAPABILITY_value(aic->capabilities, i);
            AIC_CAPABILITY *cap =
                ASN1_item_dup(ASN1_ITEM_rptr(AIC_CAPABILITY), c);
            if (cap == NULL)
                goto err;
            if (sk_AIC_CAPABILITY_push(tbs->capabilities, cap) <= 0) {
                AIC_CAPABILITY_free(cap);
                goto err;
            }
        }
    }
    if (aic->delegationMode != NULL && !ASN1_INTEGER_set(
            tbs->delegationMode, ASN1_INTEGER_get(aic->delegationMode)))
        goto err;
    if (aic->authorizationConstraints != NULL) {
        sk_AIC_CAPABILITY_free(tbs->authorizationConstraints);
        tbs->authorizationConstraints = sk_AIC_CAPABILITY_new_reserve(NULL,
                               sk_AIC_CAPABILITY_num(aic->authorizationConstraints));
        if (tbs->authorizationConstraints == NULL)
            goto err;
        for (i = 0; i < sk_AIC_CAPABILITY_num(aic->authorizationConstraints); i++) {
            AIC_CAPABILITY *c = sk_AIC_CAPABILITY_value(
                aic->authorizationConstraints, i);
            AIC_CAPABILITY *cap =
                ASN1_item_dup(ASN1_ITEM_rptr(AIC_CAPABILITY), c);
            if (cap == NULL)
                goto err;
            if (sk_AIC_CAPABILITY_push(tbs->authorizationConstraints, cap) <= 0) {
                AIC_CAPABILITY_free(cap);
                goto err;
            }
        }
    }
    if (da->requestedLifetime != NULL && !ASN1_INTEGER_set(
            tbs->requestedLifetime, ASN1_INTEGER_get(da->requestedLifetime)))
        goto err;
    if (da->timestamp != NULL
        && !ASN1_STRING_copy(tbs->timestamp, da->timestamp))
        goto err;
    if (da->nonce != NULL && !ASN1_OCTET_STRING_set(tbs->nonce,
                                                    da->nonce->data,
                                                    da->nonce->length))
        goto err;

    if (da_version == 2) {
        unsigned char md[SHA256_DIGEST_LENGTH];
        /* Fail-closed: a v2 TBS without the agent SPKI cannot be rebuilt. */
        if (agentSPKI == NULL || agentSPKILen == 0)
            goto err;
        AIC_AGENTKEYBINDING_free(tbs->agentKeyBinding);
        tbs->agentKeyBinding = AIC_AGENTKEYBINDING_new();
        if (tbs->agentKeyBinding == NULL)
            goto err;
        SHA256(agentSPKI, agentSPKILen, md);
        if (!ASN1_OCTET_STRING_set(tbs->agentKeyBinding->keyHash,
                                   md, SHA256_DIGEST_LENGTH))
            goto err;
        /* hashAlgo is always emitted (matches Go MakeAgentKeyBinding which
         * sets it even for the SHA-256 default), as a bare SEQUENCE { OID }
         * with no NULL parameters so the TBS DER is byte-identical. */
        if (tbs->agentKeyBinding->hashAlgo == NULL)
            tbs->agentKeyBinding->hashAlgo = X509_ALGOR_new();
        if (tbs->agentKeyBinding->hashAlgo == NULL)
            goto err;
        X509_ALGOR_set0(tbs->agentKeyBinding->hashAlgo,
                        OBJ_nid2obj(NID_sha256), V_ASN1_UNDEF, NULL);
    }
    return tbs;
 err:
    AIC_DATBS_free(tbs);
    return NULL;
}

/*
 * ── PQC signature OIDs (ML-DSA / Composite ML-DSA) ────────────────────────
 */

#define AIC_COMPOSITE_PREFIX "CompositeAlgorithmSignatures2025"

enum aic_trad_kind {
    AIC_TRAD_RSA_PSS,
    AIC_TRAD_RSA_PKCS15,
    AIC_TRAD_ECDSA,
    AIC_TRAD_ED25519,
    AIC_TRAD_ED448
};

typedef struct aic_composite_spec {
    const char *oid;
    const char *label;
    int mldsa_nid;
    const char *ph;
    enum aic_trad_kind trad;
    int rsa_bits;
    int trad_hash_nid;
    const char *curve_oid;
} AIC_COMPOSITE_SPEC;

static const AIC_COMPOSITE_SPEC aic_composite_specs[] = {
    { "1.3.6.1.5.5.7.6.37", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",
      NID_ML_DSA_44, "SHA256", AIC_TRAD_RSA_PSS, 2048, NID_sha256, NULL },
    { "1.3.6.1.5.5.7.6.38", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",
      NID_ML_DSA_44, "SHA256", AIC_TRAD_RSA_PKCS15, 2048, NID_sha256, NULL },
    { "1.3.6.1.5.5.7.6.39", "COMPSIG-MLDSA44-Ed25519-SHA512",
      NID_ML_DSA_44, "SHA512", AIC_TRAD_ED25519, 0, 0, NULL },
    { "1.3.6.1.5.5.7.6.40", "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
      NID_ML_DSA_44, "SHA256", AIC_TRAD_ECDSA, 0, NID_sha256,
      "1.2.840.10045.3.1.7" },
    { "1.3.6.1.5.5.7.6.41", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
      NID_ML_DSA_65, "SHA512", AIC_TRAD_RSA_PSS, 3072, NID_sha256, NULL },
    { "1.3.6.1.5.5.7.6.42", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",
      NID_ML_DSA_65, "SHA512", AIC_TRAD_RSA_PKCS15, 3072, NID_sha256, NULL },
    { "1.3.6.1.5.5.7.6.43", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
      NID_ML_DSA_65, "SHA512", AIC_TRAD_RSA_PSS, 4096, NID_sha384, NULL },
    { "1.3.6.1.5.5.7.6.44", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",
      NID_ML_DSA_65, "SHA512", AIC_TRAD_RSA_PKCS15, 4096, NID_sha384, NULL },
    { "1.3.6.1.5.5.7.6.45", "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
      NID_ML_DSA_65, "SHA512", AIC_TRAD_ECDSA, 0, NID_sha256,
      "1.2.840.10045.3.1.7" },
    { "1.3.6.1.5.5.7.6.46", "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
      NID_ML_DSA_65, "SHA512", AIC_TRAD_ECDSA, 0, NID_sha384,
      "1.3.132.0.34" },
    { "1.3.6.1.5.5.7.6.47", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",
      NID_ML_DSA_65, "SHA512", AIC_TRAD_ECDSA, 0, NID_sha256,
      "1.3.36.3.3.2.8.1.1.7" },
    { "1.3.6.1.5.5.7.6.48", "COMPSIG-MLDSA65-Ed25519-SHA512",
      NID_ML_DSA_65, "SHA512", AIC_TRAD_ED25519, 0, 0, NULL },
    { "1.3.6.1.5.5.7.6.49", "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
      NID_ML_DSA_87, "SHA512", AIC_TRAD_ECDSA, 0, NID_sha384,
      "1.3.132.0.34" },
    { "1.3.6.1.5.5.7.6.50", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",
      NID_ML_DSA_87, "SHA512", AIC_TRAD_ECDSA, 0, NID_sha384,
      "1.3.36.3.3.2.8.1.1.11" },
    { "1.3.6.1.5.5.7.6.51", "COMPSIG-MLDSA87-Ed448-SHAKE256",
      NID_ML_DSA_87, "SHAKE256", AIC_TRAD_ED448, 0, 0, NULL },
    { "1.3.6.1.5.5.7.6.52", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",
      NID_ML_DSA_87, "SHA512", AIC_TRAD_RSA_PSS, 3072, NID_sha256, NULL },
    { "1.3.6.1.5.5.7.6.53", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
      NID_ML_DSA_87, "SHA512", AIC_TRAD_RSA_PSS, 4096, NID_sha384, NULL },
    { "1.3.6.1.5.5.7.6.54", "COMPSIG-MLDSA87-ECDSA-P521-SHA512",
      NID_ML_DSA_87, "SHA512", AIC_TRAD_ECDSA, 0, NID_sha512,
      "1.3.132.0.35" }
};

static int aic_oid_eq_str(const ASN1_OBJECT *obj, const char *oid)
{
    char buf[128];
    int n;

    if (obj == NULL || oid == NULL)
        return 0;
    n = OBJ_obj2txt(buf, sizeof(buf), obj, 1);
    return n > 0 && (size_t)n < sizeof(buf) && strcmp(buf, oid) == 0;
}

static const AIC_COMPOSITE_SPEC *aic_composite_spec_find(const ASN1_OBJECT *obj)
{
    size_t i;

    if (obj == NULL)
        return NULL;
    for (i = 0; i < sizeof(aic_composite_specs) / sizeof(aic_composite_specs[0]); i++) {
        if (aic_oid_eq_str(obj, aic_composite_specs[i].oid))
            return &aic_composite_specs[i];
    }
    return NULL;
}

static int aic_is_mldsa_nid(int nid)
{
    return nid == NID_ML_DSA_44 || nid == NID_ML_DSA_65 || nid == NID_ML_DSA_87;
}

int AIC_is_pqc_signature_oid(const ASN1_OBJECT *obj)
{
    if (obj == NULL)
        return 0;
    if (aic_is_mldsa_nid(OBJ_obj2nid(obj)))
        return 1;
    return aic_composite_spec_find(obj) != NULL;
}

static const char *aic_mldsa_name(int nid)
{
    switch (nid) {
    case NID_ML_DSA_44:
        return LN_ML_DSA_44;
    case NID_ML_DSA_65:
        return LN_ML_DSA_65;
    case NID_ML_DSA_87:
        return LN_ML_DSA_87;
    default:
        return NULL;
    }
}

static size_t aic_mldsa_pub_len(int nid)
{
    switch (nid) {
    case NID_ML_DSA_44:
        return 1312;
    case NID_ML_DSA_65:
        return 1952;
    case NID_ML_DSA_87:
        return 2592;
    default:
        return 0;
    }
}

static size_t aic_mldsa_sig_len(int nid)
{
    switch (nid) {
    case NID_ML_DSA_44:
        return 2420;
    case NID_ML_DSA_65:
        return 3309;
    case NID_ML_DSA_87:
        return 4627;
    default:
        return 0;
    }
}

/*
 * ── signature OIDs ─────────────────────────────────────────────────────────
 */

/* Map sig-alg OID -> EVP digest nid (0 = none, -1 = unsupported/pss handled separately). */
static int da_digest_nid(const ASN1_OBJECT *algo)
{
    if (OBJ_obj2nid(algo) == NID_sha256WithRSAEncryption)
        return NID_sha256;
    if (OBJ_obj2nid(algo) == NID_sha384WithRSAEncryption)
        return NID_sha384;
    if (OBJ_obj2nid(algo) == NID_sha512WithRSAEncryption)
        return NID_sha512;
    if (OBJ_obj2nid(algo) == NID_ecdsa_with_SHA256)
        return NID_sha256;
    if (OBJ_obj2nid(algo) == NID_ecdsa_with_SHA384)
        return NID_sha384;
    if (OBJ_obj2nid(algo) == NID_ecdsa_with_SHA512)
        return NID_sha512;
    if (OBJ_obj2nid(algo) == NID_ED25519)
        return 0;  /* none */
    if (aic_is_mldsa_nid(OBJ_obj2nid(algo)))
        return 0;  /* pure ML-DSA, no digest */
    if (OBJ_obj2nid(algo) == NID_rsassaPss)
        return NID_sha256;  /* RSA-PSS: reference impl uses SHA-256 */
    return -1;
}

static int is_pss_oid(const ASN1_OBJECT *algo)
{
    return OBJ_obj2nid(algo) == NID_rsassaPss;
}

/*
 * ── core DA verification ──────────────────────────────────────────────────
 */

static int aic_build_tbs_der(const AIC *aic, const AIC_DELEGATIONAUTH *da,
                             int da_version,
                             const unsigned char *agentSPKI,
                             size_t agentSPKILen,
                             unsigned char **der_out, int *derlen_out)
{
    AIC_DATBS *tbs;
    unsigned char *der = NULL;
    int derlen;

    tbs = aic_build_tbs(aic, da, da_version, agentSPKI, agentSPKILen);
    if (tbs == NULL)
        return 0;
    derlen = i2d_AIC_DATBS(tbs, &der);
    AIC_DATBS_free(tbs);
    if (derlen <= 0) {
        OPENSSL_free(der);
        return 0;
    }
    *der_out = der;
    *derlen_out = derlen;
    return 1;
}

/* Verify a DA signature over `der` with an EVP_PKEY (classical / Ed25519 / ML-DSA). */
static int aic_verify_da_with_key(const AIC_DELEGATIONAUTH *da,
                                  const unsigned char *der, int derlen,
                                  EVP_PKEY *userPub)
{
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    const EVP_MD *md = NULL;
    const ASN1_OBJECT *algo = NULL;
    int ptype = V_ASN1_UNDEF;
    int ret = 0, digest_nid, sig_nid;

    if (da == NULL || da->signatureAlgorithm == NULL || userPub == NULL
        || da->signatureValue == NULL || der == NULL || derlen <= 0)
        return 0;

    X509_ALGOR_get0(&algo, &ptype, NULL, da->signatureAlgorithm);
    if (algo == NULL)
        return 0;
    if (AIC_is_pqc_signature_oid(algo) && ptype != V_ASN1_UNDEF)
        return 0;

    sig_nid = OBJ_obj2nid(algo);
    if (aic_is_mldsa_nid(sig_nid)) {
        size_t want = aic_mldsa_sig_len(sig_nid);
        if (want == 0 || (size_t)da->signatureValue->length != want)
            return 0;
        {
            const char *name = aic_mldsa_name(sig_nid);
            if (name == NULL || !EVP_PKEY_is_a(userPub, name))
                return 0;
        }
        mctx = EVP_MD_CTX_new();
        if (mctx == NULL)
            return 0;
        if (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, userPub) != 1)
            goto out;
        if (EVP_DigestVerify(mctx, da->signatureValue->data, want,
                             der, (size_t)derlen) != 1)
            goto out;
        ret = 1;
        goto out;
    }

    digest_nid = da_digest_nid(algo);
    if (digest_nid == -1 && !is_pss_oid(algo))
        goto out;

    mctx = EVP_MD_CTX_new();
    if (mctx == NULL)
        goto out;

    if (digest_nid == 0) {
        /* Ed25519: pure, no digest. */
        if (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, userPub) != 1)
            goto out;
    } else {
        md = EVP_get_digestbynid(digest_nid);
        if (md == NULL)
            goto out;
        if (EVP_DigestVerifyInit(mctx, &pctx, md, NULL, userPub) != 1)
            goto out;
        if (is_pss_oid(algo)) {
            if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1)
                goto out;
            /* salt length: match digest (RSA-PSS default in the reference impl) */
            if (EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) != 1)
                goto out;
        }
    }

    if (EVP_DigestVerifyUpdate(mctx, der, (size_t)derlen) != 1)
        goto out;
    if (EVP_DigestVerifyFinal(mctx, da->signatureValue->data,
                              da->signatureValue->length) != 1)
        goto out;
    ret = 1;

 out:
    EVP_MD_CTX_free(mctx);
    return ret;
}

/* Verify the DA signature over a single DelegationAuthTBS version. */
static int aic_verify_da_one(const AIC_DELEGATIONAUTH *da,
                             const AIC_PRINCIPALUID *pu,
                             const AIC *aic,
                             EVP_PKEY *userPub,
                             int da_version,
                             const unsigned char *agentSPKI,
                             size_t agentSPKILen)
{
    unsigned char *der = NULL;
    int derlen = 0, ret;

    if (da == NULL || pu == NULL || aic == NULL || userPub == NULL)
        return 0;
    if (!aic_build_tbs_der(aic, da, da_version, agentSPKI, agentSPKILen,
                           &der, &derlen))
        return 0;
    ret = aic_verify_da_with_key(da, der, derlen, userPub);
    OPENSSL_free(der);
    return ret;
}

/*
 * Build an EVP_PKEY from raw public-key bytes by constructing the matching
 * SubjectPublicKeyInfo and letting OpenSSL's decoder handle the key type.
 */
static EVP_PKEY *aic_pkey_from_raw(int nid, const char *curve_oid,
                                   int null_params,
                                   const unsigned char *raw, int rawlen)
{
    X509_PUBKEY *xp = NULL;
    EVP_PKEY *pk = NULL;
    ASN1_OBJECT *algobj = NULL;
    unsigned char *copy = NULL, *der = NULL;
    int ptype = V_ASN1_UNDEF, derlen;
    void *pval = NULL;
    int pval_is_obj = 0;

    if (raw == NULL || rawlen <= 0)
        return NULL;
    xp = X509_PUBKEY_new();
    algobj = OBJ_dup(OBJ_nid2obj(nid));
    copy = OPENSSL_memdup(raw, (size_t)rawlen);
    if (xp == NULL || algobj == NULL || copy == NULL)
        goto err;
    if (curve_oid != NULL) {
        ptype = V_ASN1_OBJECT;
        pval = OBJ_txt2obj(curve_oid, 1);
        pval_is_obj = 1;
        if (pval == NULL)
            goto err;
    } else if (null_params) {
        ptype = V_ASN1_NULL;
        pval = NULL;
    }
    if (!X509_PUBKEY_set0_param(xp, algobj, ptype, pval, copy, rawlen))
        goto err;
    algobj = NULL;
    copy = NULL;
    pval = NULL;
    pval_is_obj = 0;
    derlen = i2d_X509_PUBKEY(xp, &der);
    if (derlen > 0) {
        const unsigned char *p = der;
        pk = d2i_PUBKEY(NULL, &p, (long)derlen);
    }

 err:
    OPENSSL_free(der);
    X509_PUBKEY_free(xp);
    ASN1_OBJECT_free(algobj);
    OPENSSL_free(copy);
    if (pval_is_obj)
        ASN1_OBJECT_free((ASN1_OBJECT *)pval);
    return pk;
}

/* Copy the raw SPKI bytes and OID string from a DER SubjectPublicKeyInfo.
 * Requires absent AlgorithmIdentifier parameters. */
static int aic_spki_raw_copy(const unsigned char *spki, size_t spki_len,
                             char *oidbuf, size_t oidbuf_len,
                             unsigned char **raw_out, int *raw_len)
{
    const unsigned char *p = spki;
    X509_PUBKEY *xp = NULL;
    ASN1_OBJECT *obj = NULL;
    const unsigned char *pk = NULL;
    X509_ALGOR *alg = NULL;
    int pklen = 0, ptype = V_ASN1_UNDEF, n;
    unsigned char *copy = NULL;
    int ok = 0;

    if (spki == NULL || spki_len == 0)
        return 0;
    xp = d2i_X509_PUBKEY(NULL, &p, (long)spki_len);
    if (xp == NULL || p != spki + spki_len)
        goto out;
    X509_PUBKEY_get0_param(&obj, &pk, &pklen, &alg, xp);
    if (obj == NULL || pk == NULL || pklen <= 0 || alg == NULL)
        goto out;
    X509_ALGOR_get0(NULL, &ptype, NULL, alg);
    if (ptype != V_ASN1_UNDEF)
        goto out;
    n = OBJ_obj2txt(oidbuf, oidbuf_len, obj, 1);
    if (n <= 0 || (size_t)n >= oidbuf_len)
        goto out;
    copy = OPENSSL_memdup(pk, (size_t)pklen);
    if (copy == NULL)
        goto out;
    *raw_out = copy;
    *raw_len = pklen;
    copy = NULL;
    ok = 1;
 out:
    OPENSSL_free(copy);
    X509_PUBKEY_free(xp);
    return ok;
}

static int aic_spki_pqc_params_absent(const unsigned char *spki, size_t spki_len)
{
    const unsigned char *p = spki;
    X509_PUBKEY *xp = NULL;
    ASN1_OBJECT *obj = NULL;
    X509_ALGOR *alg = NULL;
    int ptype = V_ASN1_UNDEF, ok = 1;

    xp = d2i_X509_PUBKEY(NULL, &p, (long)spki_len);
    if (xp == NULL || p != spki + spki_len) {
        ok = 0;
        goto out;
    }
    X509_PUBKEY_get0_param(&obj, NULL, NULL, &alg, xp);
    if (obj != NULL && alg != NULL && AIC_is_pqc_signature_oid(obj)) {
        X509_ALGOR_get0(NULL, &ptype, NULL, alg);
        if (ptype != V_ASN1_UNDEF)
            ok = 0;
    }
 out:
    X509_PUBKEY_free(xp);
    return ok;
}

static int aic_composite_mprime(const AIC_COMPOSITE_SPEC *spec,
                                const unsigned char *msg, size_t msglen,
                                unsigned char *out, size_t outcap,
                                size_t *outlen)
{
    unsigned char ph[64];
    unsigned int phlen = 0;
    const EVP_MD *md = NULL;
    size_t prefixlen = strlen(AIC_COMPOSITE_PREFIX);
    size_t labellen = strlen(spec->label);

    if (strcmp(spec->ph, "SHAKE256") == 0) {
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (ctx == NULL)
            return 0;
        if (EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) != 1
            || EVP_DigestUpdate(ctx, msg, msglen) != 1
            || EVP_DigestFinalXOF(ctx, ph, sizeof(ph)) != 1) {
            EVP_MD_CTX_free(ctx);
            return 0;
        }
        EVP_MD_CTX_free(ctx);
        phlen = (unsigned int)sizeof(ph);
    } else {
        if (strcmp(spec->ph, "SHA256") == 0)
            md = EVP_sha256();
        else if (strcmp(spec->ph, "SHA384") == 0)
            md = EVP_sha384();
        else if (strcmp(spec->ph, "SHA512") == 0)
            md = EVP_sha512();
        else
            return 0;
        if (EVP_Digest(msg, msglen, ph, &phlen, md, NULL) != 1)
            return 0;
    }
    if (prefixlen + labellen + 1 + phlen > outcap)
        return 0;
    memcpy(out, AIC_COMPOSITE_PREFIX, prefixlen);
    memcpy(out + prefixlen, spec->label, labellen);
    out[prefixlen + labellen] = 0;
    memcpy(out + prefixlen + labellen + 1, ph, phlen);
    *outlen = prefixlen + labellen + 1 + phlen;
    return 1;
}

static int aic_verify_trad(const AIC_COMPOSITE_SPEC *spec, EVP_PKEY *pkey,
                           const unsigned char *msg, size_t msglen,
                           const unsigned char *sig, size_t siglen)
{
    EVP_MD_CTX *ctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    const EVP_MD *md = NULL;
    int ret = 0;

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        return 0;
    switch (spec->trad) {
    case AIC_TRAD_RSA_PSS:
        md = EVP_get_digestbynid(spec->trad_hash_nid);
        if (md == NULL)
            goto out;
        if (EVP_DigestVerifyInit(ctx, &pctx, md, NULL, pkey) != 1)
            goto out;
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1)
            goto out;
        if (EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) != 1)
            goto out;
        break;
    case AIC_TRAD_RSA_PKCS15:
        md = EVP_get_digestbynid(spec->trad_hash_nid);
        if (md == NULL)
            goto out;
        if (EVP_DigestVerifyInit(ctx, &pctx, md, NULL, pkey) != 1)
            goto out;
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1)
            goto out;
        break;
    case AIC_TRAD_ECDSA:
        md = EVP_get_digestbynid(spec->trad_hash_nid);
        if (md == NULL)
            goto out;
        if (EVP_DigestVerifyInit(ctx, &pctx, md, NULL, pkey) != 1)
            goto out;
        break;
    case AIC_TRAD_ED25519:
        if (siglen != 64)
            goto out;
        if (EVP_DigestVerifyInit(ctx, &pctx, NULL, NULL, pkey) != 1)
            goto out;
        break;
    case AIC_TRAD_ED448:
        if (siglen != 114)
            goto out;
        if (EVP_DigestVerifyInit(ctx, &pctx, NULL, NULL, pkey) != 1)
            goto out;
        break;
    default:
        goto out;
    }
    if (EVP_DigestVerify(ctx, sig, siglen, msg, msglen) != 1)
        goto out;
    ret = 1;
 out:
    EVP_MD_CTX_free(ctx);
    return ret;
}

static int aic_verify_composite(const AIC_COMPOSITE_SPEC *spec,
                                const unsigned char *userSPKI,
                                size_t userSPKILen,
                                const unsigned char *msg, size_t msglen,
                                const unsigned char *sig, size_t siglen)
{
    char spki_oid[128];
    unsigned char *raw = NULL;
    int rawlen = 0;
    EVP_PKEY *mldsa_pub = NULL, *trad_pub = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char mprime[256];
    size_t mprimelen = 0, mldsa_publen, mldsa_siglen;
    const unsigned char *tradraw;
    int tradlen, ret = 0;

    if (spec == NULL || userSPKI == NULL || sig == NULL)
        return 0;
    if (!aic_spki_raw_copy(userSPKI, userSPKILen, spki_oid, sizeof(spki_oid),
                           &raw, &rawlen))
        return 0;
    if (strcmp(spki_oid, spec->oid) != 0)
        goto out;
    mldsa_publen = aic_mldsa_pub_len(spec->mldsa_nid);
    if (mldsa_publen == 0 || (size_t)rawlen <= mldsa_publen)
        goto out;
    mldsa_pub = aic_pkey_from_raw(spec->mldsa_nid, NULL, 0,
                                  raw, (int)mldsa_publen);
    if (mldsa_pub == NULL
        || !EVP_PKEY_is_a(mldsa_pub, aic_mldsa_name(spec->mldsa_nid)))
        goto out;
    tradraw = raw + mldsa_publen;
    tradlen = rawlen - (int)mldsa_publen;
    switch (spec->trad) {
    case AIC_TRAD_RSA_PSS:
    case AIC_TRAD_RSA_PKCS15:
        trad_pub = aic_pkey_from_raw(NID_rsaEncryption, NULL, 1,
                                     tradraw, tradlen);
        if (trad_pub == NULL
            || EVP_PKEY_get_bits(trad_pub) != spec->rsa_bits)
            goto out;
        break;
    case AIC_TRAD_ECDSA:
        trad_pub = aic_pkey_from_raw(NID_X9_62_id_ecPublicKey,
                                     spec->curve_oid, 0, tradraw, tradlen);
        if (trad_pub == NULL)
            goto out;
        break;
    case AIC_TRAD_ED25519:
        if (tradlen != 32)
            goto out;
        trad_pub = aic_pkey_from_raw(NID_ED25519, NULL, 0, tradraw, tradlen);
        if (trad_pub == NULL)
            goto out;
        break;
    case AIC_TRAD_ED448:
        if (tradlen != 57)
            goto out;
        trad_pub = aic_pkey_from_raw(NID_ED448, NULL, 0, tradraw, tradlen);
        if (trad_pub == NULL)
            goto out;
        break;
    default:
        goto out;
    }
    if (!aic_composite_mprime(spec, msg, msglen, mprime, sizeof(mprime),
                              &mprimelen))
        goto out;
    mldsa_siglen = aic_mldsa_sig_len(spec->mldsa_nid);
    if (mldsa_siglen == 0 || siglen <= mldsa_siglen)
        goto out;
    {
        OSSL_PARAM params[2];
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            (void *)spec->label, strlen(spec->label));
        params[1] = OSSL_PARAM_construct_end();
        mctx = EVP_MD_CTX_new();
        if (mctx == NULL)
            goto out;
        if (EVP_DigestVerifyInit_ex(mctx, &pctx, NULL, NULL, NULL,
                                    mldsa_pub, params) != 1)
            goto out;
        if (EVP_DigestVerify(mctx, sig, mldsa_siglen, mprime,
                             mprimelen) != 1)
            goto out;
        EVP_MD_CTX_free(mctx);
        mctx = NULL;
    }
    if (!aic_verify_trad(spec, trad_pub, mprime, mprimelen,
                         sig + mldsa_siglen, siglen - mldsa_siglen))
        goto out;
    ret = 1;
 out:
    OPENSSL_free(raw);
    EVP_PKEY_free(mldsa_pub);
    EVP_PKEY_free(trad_pub);
    EVP_MD_CTX_free(mctx);
    return ret;
}

/* Verify the DA signature over a single DelegationAuthTBS version using the
 * principal's DER SPKI. Supports classical, ML-DSA and Composite ML-DSA. */
static int aic_verify_da_one_spki(const AIC_DELEGATIONAUTH *da,
                                  const AIC_PRINCIPALUID *pu,
                                  const AIC *aic,
                                  const unsigned char *userSPKI,
                                  size_t userSPKILen,
                                  int da_version,
                                  const unsigned char *agentSPKI,
                                  size_t agentSPKILen)
{
    const ASN1_OBJECT *algo = NULL;
    const AIC_COMPOSITE_SPEC *cspec;
    unsigned char *der = NULL;
    int derlen = 0, ptype = V_ASN1_UNDEF, ret = 0;
    EVP_PKEY *userPub = NULL;
    const unsigned char *p;

    if (da == NULL || pu == NULL || aic == NULL || da->signatureAlgorithm == NULL
        || da->signatureValue == NULL || userSPKI == NULL || userSPKILen == 0)
        return 0;
    X509_ALGOR_get0(&algo, &ptype, NULL, da->signatureAlgorithm);
    if (algo == NULL)
        return 0;
    if (AIC_is_pqc_signature_oid(algo) && ptype != V_ASN1_UNDEF)
        return 0;
    if (!aic_spki_pqc_params_absent(userSPKI, userSPKILen))
        return 0;
    if (!aic_build_tbs_der(aic, da, da_version, agentSPKI, agentSPKILen,
                           &der, &derlen))
        return 0;
    cspec = aic_composite_spec_find(algo);
    if (cspec != NULL) {
        ret = aic_verify_composite(cspec, userSPKI, userSPKILen,
                                   der, (size_t)derlen,
                                   da->signatureValue->data,
                                   (size_t)da->signatureValue->length);
        goto out;
    }
    p = userSPKI;
    userPub = d2i_PUBKEY(NULL, &p, (long)userSPKILen);
    if (userPub == NULL || p != userSPKI + userSPKILen)
        goto out;
    ret = aic_verify_da_with_key(da, der, (size_t)derlen, userPub);
 out:
    EVP_PKEY_free(userPub);
    OPENSSL_free(der);
    return ret;
}


int AIC_cert_has_composite_spki(X509 *cert)
{
    X509_PUBKEY *xp;
    ASN1_OBJECT *obj = NULL;

    if (cert == NULL)
        return 0;
    xp = X509_get_X509_PUBKEY(cert);
    if (xp == NULL)
        return 0;
    X509_PUBKEY_get0_param(&obj, NULL, NULL, NULL, xp);
    return obj != NULL && aic_composite_spec_find(obj) != NULL;
}

int AIC_check_composite_sig_alg_match(X509 *issuer, const X509 *subject)
{
    X509_PUBKEY *xp;
    ASN1_OBJECT *spki_obj = NULL;
    const ASN1_BIT_STRING *sig = NULL;
    const X509_ALGOR *sigalg = NULL;
    const ASN1_OBJECT *sig_obj = NULL;
    char spki_oid[128];
    size_t i;
    int n, found = 0;

    if (issuer == NULL || subject == NULL)
        return 0;
    xp = X509_get_X509_PUBKEY(issuer);
    if (xp == NULL)
        return 0;
    X509_PUBKEY_get0_param(&spki_obj, NULL, NULL, NULL, xp);
    if (spki_obj == NULL)
        return 0;
    n = OBJ_obj2txt(spki_oid, sizeof(spki_oid), spki_obj, 1);
    if (n <= 0 || (size_t)n >= sizeof(spki_oid))
        return 0;
    for (i = 0; i < sizeof(aic_composite_specs) / sizeof(aic_composite_specs[0]); i++) {
        if (strcmp(spki_oid, aic_composite_specs[i].oid) == 0) {
            found = 1;
            break;
        }
    }
    if (!found)
        return 0;
    X509_get0_signature(&sig, &sigalg, subject);
    if (sigalg == NULL)
        return 0;
    X509_ALGOR_get0(&sig_obj, NULL, NULL, sigalg);
    return sig_obj != NULL && aic_oid_eq_str(sig_obj, spki_oid);
}

int AIC_verify_x509_cert_signature(X509 *cert, X509 *issuer)
{
    const ASN1_BIT_STRING *sig = NULL;
    const X509_ALGOR *sigalg = NULL, *tbsalg = NULL;
    const ASN1_OBJECT *algo = NULL;
    const AIC_COMPOSITE_SPEC *cspec;
    X509_PUBKEY *ispk = NULL;
    unsigned char *issuerSPKI = NULL, *tbs = NULL;
    int issuerSPKILen = 0, tbslen = 0, ptype = V_ASN1_UNDEF, ret = 0;
    EVP_PKEY *pkey = NULL;

    if (cert == NULL || issuer == NULL)
        return 0;
    X509_get0_signature(&sig, &sigalg, cert);
    tbsalg = X509_get0_tbs_sigalg(cert);
    if (sig == NULL || sigalg == NULL || tbsalg == NULL)
        return 0;
    if (X509_ALGOR_cmp(sigalg, tbsalg) != 0)
        return 0;
    X509_ALGOR_get0(&algo, &ptype, NULL, sigalg);
    if (algo == NULL)
        return 0;

    cspec = aic_composite_spec_find(algo);
    if (cspec != NULL) {
        if (ptype != V_ASN1_UNDEF)
            return 0;
        ispk = X509_get_X509_PUBKEY(issuer);
        if (ispk == NULL)
            return -1;
        issuerSPKILen = i2d_X509_PUBKEY(ispk, &issuerSPKI);
        if (issuerSPKILen <= 0) {
            OPENSSL_free(issuerSPKI);
            return -1;
        }
        tbslen = i2d_re_X509_tbs(cert, &tbs);
        if (tbslen <= 0) {
            OPENSSL_free(issuerSPKI);
            OPENSSL_free(tbs);
            return 0;
        }
        ret = aic_verify_composite(cspec, issuerSPKI, (size_t)issuerSPKILen,
                                   tbs, (size_t)tbslen,
                                   sig->data, (size_t)sig->length) ? 1 : 0;
        OPENSSL_free(issuerSPKI);
        OPENSSL_free(tbs);
        return ret;
    }

    if (AIC_is_pqc_signature_oid(algo) && ptype != V_ASN1_UNDEF)
        return 0;
    pkey = X509_get0_pubkey(issuer);
    if (pkey == NULL)
        return -1;
    return X509_verify(cert, pkey) > 0 ? 1 : 0;
}

int AIC_verify_da_ex(const AIC_DELEGATIONAUTH *da, const AIC_PRINCIPALUID *pu,
                     const AIC *aic, EVP_PKEY *userPub,
                     const unsigned char *agentSPKI, size_t agentSPKILen,
                     int *daVersion)
{
    int version;
    int ok;

    if (daVersion != NULL)
        *daVersion = 0;
    if (da == NULL || pu == NULL || aic == NULL || userPub == NULL)
        return 0;

    version = aic->version == NULL ? 1 : (int)ASN1_INTEGER_get(aic->version);
    switch (version) {
    case 1:
        ok = aic_verify_da_one(da, pu, aic, userPub, 1, NULL, 0);
        if (ok && daVersion != NULL) *daVersion = 1;
        return ok;
    case 2:
        /* Fail-closed: v2 without an agent SPKI cannot be validated. */
        if (agentSPKI == NULL || agentSPKILen == 0)
            return 0;
        ok = aic_verify_da_one(da, pu, aic, userPub, 2,
                               agentSPKI, agentSPKILen);
        if (ok && daVersion != NULL) *daVersion = 2;
        return ok;
    default:
        /* Unsupported version (types rule: only 1 and 2 are valid). */
        return 0;
    }
}

int AIC_verify_da_spki(const AIC_DELEGATIONAUTH *da, const AIC_PRINCIPALUID *pu,
                       const AIC *aic,
                       const unsigned char *userSPKI, size_t userSPKILen,
                       const unsigned char *agentSPKI, size_t agentSPKILen,
                       int *daVersion)
{
    int version;
    int ok;

    if (daVersion != NULL)
        *daVersion = 0;
    if (da == NULL || pu == NULL || aic == NULL || userSPKI == NULL
        || userSPKILen == 0)
        return 0;

    version = aic->version == NULL ? 1 : (int)ASN1_INTEGER_get(aic->version);
    switch (version) {
    case 1:
        ok = aic_verify_da_one_spki(da, pu, aic, userSPKI, userSPKILen, 1,
                                    NULL, 0);
        if (ok && daVersion != NULL) *daVersion = 1;
        return ok;
    case 2:
        if (agentSPKI == NULL || agentSPKILen == 0)
            return 0;
        ok = aic_verify_da_one_spki(da, pu, aic, userSPKI, userSPKILen, 2,
                                    agentSPKI, agentSPKILen);
        if (ok && daVersion != NULL) *daVersion = 2;
        return ok;
    default:
        return 0;
    }
}

int AIC_verify_da(const AIC_DELEGATIONAUTH *da, const AIC_PRINCIPALUID *pu,
                  const AIC *aic, EVP_PKEY *userPub)
{
    return AIC_verify_da_ex(da, pu, aic, userPub, NULL, 0, NULL);
}

/* Resolve principalUid.hashAlgo to the digest (absent defaults to SHA-256). */
static const EVP_MD *aic_hash_md_for_pu(const AIC_PRINCIPALUID *pu)
{
    const ASN1_OBJECT *oid = (pu != NULL && pu->hashAlgo != NULL)
        ? pu->hashAlgo->algorithm : NULL;
    if (oid == NULL || aic_oid_eq_str(oid, "2.16.840.1.101.3.4.2.1"))
        return EVP_sha256();
    if (aic_oid_eq_str(oid, "2.16.840.1.101.3.4.2.2"))
        return EVP_sha384();
    if (aic_oid_eq_str(oid, "2.16.840.1.101.3.4.2.3"))
        return EVP_sha512();
    if (aic_oid_eq_str(oid, "2.16.840.1.101.3.4.2.8"))
        return EVP_sha3_256();
    if (aic_oid_eq_str(oid, "2.16.840.1.101.3.4.2.9"))
        return EVP_sha3_384();
    if (aic_oid_eq_str(oid, "2.16.840.1.101.3.4.2.10"))
        return EVP_sha3_512();
    return NULL;
}

/* SPKI hash cross-check: principalUid.keyHash == hashAlgo(SPKI DER). */
static int aic_keyhash_matches(const AIC_PRINCIPALUID *pu, X509 *userCert)
{
    X509_PUBKEY *spki = X509_get_X509_PUBKEY(userCert);
    unsigned char *der = NULL;
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    const EVP_MD *md_type;
    const unsigned char *kh;
    int derlen, khlen, match;

    if (spki == NULL || pu == NULL || pu->keyHash == NULL)
        return 0;
    md_type = aic_hash_md_for_pu(pu);
    if (md_type == NULL)
        return 0;
    derlen = i2d_X509_PUBKEY(spki, &der);
    if (derlen <= 0) {
        OPENSSL_free(der);
        return 0;
    }
    if (EVP_Digest(der, (size_t)derlen, md, &mdlen, md_type, NULL) != 1) {
        OPENSSL_free(der);
        return 0;
    }
    OPENSSL_free(der);

    kh = pu->keyHash->data;
    khlen = pu->keyHash->length;
    if (khlen != (int)mdlen)
        return 0;
    match = (CRYPTO_memcmp(md, kh, mdlen) == 0);
    return match;
}

int AIC_validate_spiffe_agent_id(const char *spiffe_id, const char *agent_id)
{
    const char *host, *slash, *path, *last, *seg;
    size_t hlen, plen, i;
    int has_dot = 0;

    if (spiffe_id == NULL || spiffe_id[0] == '\0')
        return 1;
    if (agent_id == NULL || agent_id[0] == '\0')
        return 0;
    if (strncmp(spiffe_id, "spiffe://", 9) != 0)
        return 0;
    host = spiffe_id + 9;
    if (host[0] == '\0' || host[0] == '/')
        return 0;
    slash = strchr(host, '/');
    if (slash == NULL)
        return 0;
    hlen = (size_t)(slash - host);
    if (hlen == 0 || hlen > 255)
        return 0;
    for (i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)host[i];
        char lc = (char)((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
        if (!((lc >= 'a' && lc <= 'z') || (lc >= '0' && lc <= '9') ||
              lc == '-' || lc == '_' || lc == '.'))
            return 0;
        if (lc == '.')
            has_dot = 1;
    }
    if (!has_dot || host[0] == '.' || host[hlen - 1] == '.')
        return 0;
    if (strstr(host, "..") != NULL)
        return 0;
    path = slash + 1;
    plen = strlen(path);
    if (plen == 0 || path[plen - 1] == '/')
        return 0;
    if (strchr(path, '?') != NULL || strchr(path, '#') != NULL)
        return 0;
    for (i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c <= 0x20 || c == 0x7f || c == '\\')
            return 0;
    }
    if (strcmp(agent_id, spiffe_id) == 0)
        return 1;
    last = strrchr(path, '/');
    seg = last != NULL ? last + 1 : path;
    if (seg[0] == '\0')
        return 0;
    return strcmp(seg, agent_id) == 0;
}

static int aic_cert_spiffe_san(X509 *cert, char *out, size_t outcap)
{
    GENERAL_NAMES *gens;
    int i, found = 0;
    if (cert == NULL || out == NULL || outcap == 0)
        return 0;
    gens = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (gens == NULL)
        return 0;
    for (i = 0; i < sk_GENERAL_NAME_num(gens); i++) {
        GENERAL_NAME *gn = sk_GENERAL_NAME_value(gens, i);
        if (gn != NULL && gn->type == GEN_URI
            && gn->d.uniformResourceIdentifier != NULL) {
            const ASN1_IA5STRING *uri = gn->d.uniformResourceIdentifier;
            int len = ASN1_STRING_length(uri);
            const unsigned char *data = ASN1_STRING_get0_data(uri);
            if (len > 0 && data != NULL && len >= 9 &&
                CRYPTO_memcmp(data, "spiffe://", 9) == 0) {
                if ((size_t)len >= outcap ||
                    memchr(data, '\0', (size_t)len) != NULL) {
                    found = -1;
                    break;
                }
                memcpy(out, data, (size_t)len);
                out[len] = '\0';
                found = 1;
                break;
            }
        }
    }
    GENERAL_NAMES_free(gens);
    return found;
}

static int aic_cert_outer_sig_is_pqc(X509 *cert)
{
    const ASN1_BIT_STRING *sig = NULL;
    const X509_ALGOR *alg = NULL;
    if (cert == NULL)
        return 0;
    X509_get0_signature(&sig, &alg, cert);
    return alg != NULL && AIC_is_pqc_signature_oid(alg->algorithm);
}

static int aic_cert_spki_is_pqc(X509 *cert)
{
    X509_PUBKEY *spki;
    ASN1_OBJECT *alg = NULL;
    if (cert == NULL)
        return 0;
    spki = X509_get_X509_PUBKEY(cert);
    if (spki == NULL || X509_PUBKEY_get0_param(&alg, NULL, NULL, NULL, spki) != 1)
        return 0;
    return AIC_is_pqc_signature_oid(alg);
}

static X509 *aic_find_user_by_keyhash(const AIC_PRINCIPALUID *pu,
                                      STACK_OF(X509) *untrusted)
{
    int i;
    if (untrusted == NULL || pu == NULL)
        return NULL;
    for (i = 0; i < sk_X509_num(untrusted); i++) {
        X509 *x = sk_X509_value(untrusted, i);
        if (aic_keyhash_matches(pu, x))
            return x;
    }
    return NULL;
}

/*
 * ── replay cache ──────────────────────────────────────────────────────────
 *
 * Bounded in-process nonce cache: open-addressed hash table with 32-byte
 * nonces, optional TTL expiry, tombstones for expired entries, and a hard
 * fail-closed cap of AIC_REPLAY_MAX_ENTRIES live nonces. Insertions are
 * protected by a per-context write lock and use a keyed SipHash-2-4 variant
 * to resist adversarial bucket collisions.
 */

#define AIC_REPLAY_MAX_ENTRIES 65536
#define AIC_REPLAY_MAX_CAP (AIC_REPLAY_MAX_ENTRIES * 2)
#define AIC_REPLAY_SLOT_EMPTY 0
#define AIC_REPLAY_SLOT_LIVE 1
#define AIC_REPLAY_SLOT_TOMB 2

typedef struct aic_replay_slot_st {
    unsigned char nonce[32];
    uint64_t expires;
    unsigned char state;
} AIC_REPLAY_SLOT;

struct aic_replay_ctx_st {
    AIC_REPLAY_SLOT *slots;
    size_t cap;
    size_t n;
    size_t tomb;
    uint64_t hash_key[2];
    uint32_t ttl_seconds; /* 0 = no expiry */
    AIC_replay_store_cb store_cb;
    void *store_arg;
    CRYPTO_RWLOCK *lock;
};

static uint64_t aic_replay_rotl64(uint64_t x, int b)
{
    return (x << b) | (x >> (64 - b));
}

#define AIC_REPLAY_SIPROUND() do { \
    v0 += v1; v1 = aic_replay_rotl64(v1, 13); v1 ^= v0; \
    v0 = aic_replay_rotl64(v0, 32); \
    v2 += v3; v3 = aic_replay_rotl64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = aic_replay_rotl64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = aic_replay_rotl64(v1, 17); v1 ^= v2; \
    v2 = aic_replay_rotl64(v2, 32); \
} while (0)

static uint64_t aic_replay_hash(const AIC_REPLAY_CTX *ctx,
                                const unsigned char *nonce)
{
    uint64_t v0 = ctx->hash_key[0] ^ UINT64_C(0x736f6d6570736575);
    uint64_t v1 = ctx->hash_key[1] ^ UINT64_C(0x646f72616e646f6d);
    uint64_t v2 = ctx->hash_key[0] ^ UINT64_C(0x6c7967656e657261);
    uint64_t v3 = ctx->hash_key[1] ^ UINT64_C(0x7465646279746573);
    uint64_t m, b;
    int i;

    for (i = 0; i < 4; i++) {
        memcpy(&m, nonce + i * 8, sizeof(m));
        v3 ^= m;
        AIC_REPLAY_SIPROUND();
        AIC_REPLAY_SIPROUND();
        v0 ^= m;
    }
    b = (uint64_t)32U << 56;
    v3 ^= b;
    AIC_REPLAY_SIPROUND();
    AIC_REPLAY_SIPROUND();
    v0 ^= b;
    v2 ^= UINT64_C(0xff);
    AIC_REPLAY_SIPROUND();
    AIC_REPLAY_SIPROUND();
    AIC_REPLAY_SIPROUND();
    AIC_REPLAY_SIPROUND();
    return v0 ^ v1 ^ v2 ^ v3;
}

static int aic_replay_rehash(AIC_REPLAY_CTX *ctx, uint64_t now)
{
    AIC_REPLAY_SLOT *old = ctx->slots;
    size_t oldcap = ctx->cap;
    AIC_REPLAY_SLOT *slots;
    size_t live = 0, i, cap, idx;

    for (i = 0; i < oldcap; i++) {
        if (old[i].state != AIC_REPLAY_SLOT_LIVE)
            continue;
        if (ctx->ttl_seconds > 0 && old[i].expires <= now)
            continue;
        live++;
    }
    if (live >= AIC_REPLAY_MAX_ENTRIES) {
        /* Bound reached with no expired slots to reclaim. */
        return 0;
    }
    cap = 16;
    while (cap < (live + 1) * 2 && cap < AIC_REPLAY_MAX_CAP)
        cap <<= 1;
    if (cap < (live + 1) * 2)
        return 0;
    slots = OPENSSL_zalloc(cap * sizeof(*slots));
    if (slots == NULL)
        return 0;
    for (i = 0; i < oldcap; i++) {
        if (old[i].state != AIC_REPLAY_SLOT_LIVE)
            continue;
        if (ctx->ttl_seconds > 0 && old[i].expires <= now)
            continue;
        idx = (size_t)aic_replay_hash(ctx, old[i].nonce) & (cap - 1);
        while (slots[idx].state == AIC_REPLAY_SLOT_LIVE)
            idx = (idx + 1) & (cap - 1);
        memcpy(slots[idx].nonce, old[i].nonce, 32);
        slots[idx].expires = old[i].expires;
        slots[idx].state = AIC_REPLAY_SLOT_LIVE;
    }
    OPENSSL_free(old);
    ctx->slots = slots;
    ctx->cap = cap;
    ctx->n = live;
    ctx->tomb = 0;
    return 1;
}

static int aic_replay_prepare(AIC_REPLAY_CTX *ctx, uint64_t now)
{
    if (ctx->slots == NULL || ctx->cap == 0)
        return aic_replay_rehash(ctx, now);
    if (ctx->n >= AIC_REPLAY_MAX_ENTRIES
        || (ctx->n + ctx->tomb + 1) * 2 > ctx->cap)
        return aic_replay_rehash(ctx, now);
    return 1;
}

AIC_REPLAY_CTX *AIC_replay_new(void)
{
    AIC_REPLAY_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    ctx->lock = CRYPTO_THREAD_lock_new();
    if (ctx->lock == NULL) {
        OPENSSL_free(ctx);
        return NULL;
    }
    if (RAND_bytes((unsigned char *)ctx->hash_key,
                   (int)sizeof(ctx->hash_key)) != 1) {
        ctx->hash_key[0] = UINT64_C(0x0706050403020100);
        ctx->hash_key[1] = UINT64_C(0x0f0e0d0c0b0a0908);
    }
    return ctx;
}

void AIC_replay_set_ttl(AIC_REPLAY_CTX *ctx, uint32_t ttl_seconds)
{
    if (ctx == NULL || ctx->lock == NULL)
        return;
    if (!CRYPTO_THREAD_write_lock(ctx->lock))
        return;
    ctx->ttl_seconds = ttl_seconds;
    CRYPTO_THREAD_unlock(ctx->lock);
}

int AIC_replay_set_store(AIC_REPLAY_CTX *ctx, AIC_replay_store_cb cb,
                         void *arg)
{
    if (ctx == NULL || ctx->lock == NULL)
        return 0;
    if (!CRYPTO_THREAD_write_lock(ctx->lock))
        return 0;
    ctx->store_cb = cb;
    ctx->store_arg = arg;
    CRYPTO_THREAD_unlock(ctx->lock);
    return 1;
}

void AIC_replay_free(AIC_REPLAY_CTX *ctx)
{
    if (ctx == NULL)
        return;
    CRYPTO_THREAD_lock_free(ctx->lock);
    OPENSSL_free(ctx->slots);
    OPENSSL_free(ctx);
}

int AIC_replay_check(AIC_REPLAY_CTX *ctx, const unsigned char *nonce,
                     size_t nonce_len)
{
    size_t i, idx, insert_idx = (size_t)-1;
    uint64_t now = 0;
    int ret = 0;
    AIC_replay_store_cb store_cb;
    void *store_arg;
    uint32_t ttl;

    if (ctx == NULL || nonce == NULL || nonce_len != 32 || ctx->lock == NULL)
        return 0;
    if (!CRYPTO_THREAD_write_lock(ctx->lock))
        return 0;
    store_cb = ctx->store_cb;
    store_arg = ctx->store_arg;
    ttl = ctx->ttl_seconds;
    CRYPTO_THREAD_unlock(ctx->lock);
    if (store_cb != NULL)
        return store_cb(nonce, nonce_len, ttl, store_arg) == 1 ? 1 : 0;
    if (!CRYPTO_THREAD_write_lock(ctx->lock))
        return 0;
    if (ctx->ttl_seconds > 0)
        now = (uint64_t)time(NULL);
    if (!aic_replay_prepare(ctx, now))
        goto out;
    idx = (size_t)aic_replay_hash(ctx, nonce) & (ctx->cap - 1);
    for (i = 0; i < ctx->cap; i++) {
        AIC_REPLAY_SLOT *slot = &ctx->slots[idx];

        if (slot->state == AIC_REPLAY_SLOT_EMPTY) {
            insert_idx = idx;
            break;
        }
        if (slot->state == AIC_REPLAY_SLOT_TOMB) {
            if (insert_idx == (size_t)-1)
                insert_idx = idx;
        } else if (ctx->ttl_seconds > 0 && slot->expires <= now) {
            slot->state = AIC_REPLAY_SLOT_TOMB;
            ctx->n--;
            ctx->tomb++;
            if (insert_idx == (size_t)-1)
                insert_idx = idx;
        } else if (CRYPTO_memcmp(slot->nonce, nonce, 32) == 0) {
            goto out; /* replay */
        }
        idx = (idx + 1) & (ctx->cap - 1);
    }
    if (insert_idx == (size_t)-1)
        goto out; /* table unexpectedly full: fail closed */
    if (ctx->slots[insert_idx].state == AIC_REPLAY_SLOT_TOMB)
        ctx->tomb--;
    memcpy(ctx->slots[insert_idx].nonce, nonce, 32);
    ctx->slots[insert_idx].expires =
        (ctx->ttl_seconds > 0) ? (now + ctx->ttl_seconds) : 0;
    ctx->slots[insert_idx].state = AIC_REPLAY_SLOT_LIVE;
    ctx->n++;
    ret = 1;
out:
    CRYPTO_THREAD_unlock(ctx->lock);
    return ret;
}

static int aic_verify_cert_core(X509 *cert, STACK_OF(X509) *untrusted,
                                X509_STORE_CTX *ctx,
                                const AIC_VERIFY_OPTS *opts,
                                int *x509_err);

static time_t aic_verify_time(X509_STORE_CTX *ctx, const AIC_VERIFY_OPTS *opts)
{
    if (opts != NULL && opts->check_time != 0)
        return (time_t)opts->check_time;
    if (ctx != NULL) {
        X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(ctx);
        if (param != NULL
            && (X509_VERIFY_PARAM_get_flags(param) & X509_V_FLAG_USE_CHECK_TIME) != 0)
            return X509_VERIFY_PARAM_get_time(param);
    }
    return time(NULL);
}

/*
 * ── high-level verify ─────────────────────────────────────────────────────
 */

int AIC_verify_cert(X509 *cert, STACK_OF(X509) *untrusted,
                    const AIC_VERIFY_OPTS *opts)
{
    int x509_err = X509_V_OK;
    return aic_verify_cert_core(cert, untrusted, NULL, opts, &x509_err);
}

static int aic_set_err(int *x509_err, int code)
{
    if (x509_err != NULL)
        *x509_err = code;
    return 0;
}

static int aic_name_eq_utf8(const X509_NAME *name, int nid, const ASN1_UTF8STRING *want)
{
    int idx, last = -1;
    X509_NAME_ENTRY *ne;
    ASN1_STRING *s;

    if (name == NULL || want == NULL)
        return 0;
    while ((idx = X509_NAME_get_index_by_NID(name, nid, last)) >= 0)
        last = idx;
    if (last < 0)
        return 0;
    ne = X509_NAME_get_entry(name, last);
    s = ne != NULL ? X509_NAME_ENTRY_get_data(ne) : NULL;
    if (s == NULL)
        return 0;
    return ASN1_STRING_length(s) == ASN1_STRING_length(want)
        && memcmp(ASN1_STRING_get0_data(s), ASN1_STRING_get0_data(want),
                  (size_t)ASN1_STRING_length(want)) == 0;
}

static int aic_cert_matches_principal_identity(const X509 *cert, const AIC_PRINCIPALUID *uid)
{
    const X509_NAME *subj;
    if (cert == NULL || uid == NULL)
        return 0;
    subj = X509_get_subject_name(cert);
    /* Convention: realm -> O (organizationName), identifier -> CN. */
    return aic_name_eq_utf8(subj, NID_commonName, uid->identifier)
        && aic_name_eq_utf8(subj, NID_organizationName, uid->realm);
}

static X509 *aic_find_principal(X509_STORE_CTX *ctx, STACK_OF(X509) *untrusted,
                                const AIC_PRINCIPALUID *uid,
                                unsigned int flags, int *x509_err)
{
    X509_STORE *store = ctx != NULL ? X509_STORE_CTX_get0_store(ctx) : NULL;
    X509 *cand = NULL;

    if ((flags & AIC_VERIFY_CHECK_SPKI) == 0) {
        if (untrusted != NULL && sk_X509_num(untrusted) > 0)
            return sk_X509_value(untrusted, 0);
        return NULL;
    }

    if (store != NULL && store->aic_principal_cb != NULL) {
        cand = store->aic_principal_cb(ctx, uid, store->aic_principal_arg);
        if (cand != NULL) {
            /* Verify the returned cert actually matches keyHash. */
            unsigned char md[EVP_MAX_MD_SIZE];
            unsigned int mdlen = 0;
            const EVP_MD *hash = aic_hash_md_for_pu(uid);
            X509_PUBKEY *spk = X509_get_X509_PUBKEY(cand);
            unsigned char *spki = NULL;
            int spki_len = 0;
            if (hash == NULL)
                return NULL;
            if (spk != NULL)
                spki_len = i2d_X509_PUBKEY(spk, &spki);
            if (spki_len <= 0 || !EVP_Digest(spki, (size_t)spki_len, md, &mdlen, hash, NULL)
                || (size_t)ASN1_STRING_length(uid->keyHash) != mdlen
                || CRYPTO_memcmp(ASN1_STRING_get0_data(uid->keyHash), md, mdlen) != 0) {
                OPENSSL_free(spki);
                aic_set_err(x509_err, X509_V_ERR_AIC_PRINCIPAL_MISMATCH);
                return NULL;
            }
            OPENSSL_free(spki);
            return cand;
        }
        /* callback returned NULL - fall through to local search */
    }

    cand = aic_find_user_by_keyhash(uid, untrusted);
    if (cand != NULL)
        return cand;
    /* Try the verified chain too. */
    if (ctx != NULL) {
        STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(ctx);
        cand = aic_find_user_by_keyhash(uid, chain);
        if (cand != NULL)
            return cand;
    }

    /* No keyHash match. If a cert looks like the same principal identity but
     * keyHash differs, report mismatch for clearer diagnostics. */
    {
        int i;
        if (untrusted != NULL) {
            for (i = 0; i < sk_X509_num(untrusted); i++) {
                if (aic_cert_matches_principal_identity(sk_X509_value(untrusted, i), uid)) {
                    aic_set_err(x509_err, X509_V_ERR_AIC_PRINCIPAL_MISMATCH);
                    return NULL;
                }
            }
        }
        if (ctx != NULL) {
            STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(ctx);
            for (i = 0; chain != NULL && i < sk_X509_num(chain); i++) {
                if (aic_cert_matches_principal_identity(sk_X509_value(chain, i), uid)) {
                    aic_set_err(x509_err, X509_V_ERR_AIC_PRINCIPAL_MISMATCH);
                    return NULL;
                }
            }
        }
    }
    aic_set_err(x509_err, X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND);
    return NULL;
}

/* Core verification. Returns 1 on success, 0 on failure, -1 if no AIC and
 * not required. Sets *x509_err to a precise X509_V_ERR_AIC_* reason on failure. */
static int aic_verify_cert_core(X509 *cert, STACK_OF(X509) *untrusted,
                                X509_STORE_CTX *ctx,
                                const AIC_VERIFY_OPTS *opts,
                                int *x509_err)
{
    AIC *aic = NULL;
    X509 *userCert = NULL;
    int crit = 0, idx = -1, ret = 0;
    unsigned int flags;
    const AIC_DELEGATIONAUTH *da;
    X509_STORE *store = ctx != NULL ? X509_STORE_CTX_get0_store(ctx) : NULL;

    if (x509_err != NULL)
        *x509_err = X509_V_OK;
    if (cert == NULL)
        return aic_set_err(x509_err, X509_V_ERR_AIC_EXTENSION_INVALID);

    flags = opts == NULL ? AIC_VERIFY_DEFAULT : opts->flags;

    idx = X509_get_ext_by_NID(cert, NID_AIC, -1);
    if (idx < 0) {
        if (flags & AIC_VERIFY_REQUIRE)
            return aic_set_err(x509_err, X509_V_ERR_AIC_MISSING);
        return -1;
    }
    if (X509_get_ext_by_NID(cert, NID_AIC, idx) >= 0)
        return aic_set_err(x509_err, X509_V_ERR_AIC_EXTENSION_INVALID);

    aic = X509_get_ext_d2i(cert, NID_AIC, &crit, NULL);
    if (aic == NULL)
        return aic_set_err(x509_err, X509_V_ERR_AIC_EXTENSION_INVALID);

    if (!AIC_validate(aic, NULL)) {
        aic_set_err(x509_err, X509_V_ERR_AIC_EXTENSION_INVALID);
        goto out;
    }

    if (flags & AIC_VERIFY_CHECK_SPIFFE) {
        char spiffe_san[512];
        char agent_buf[257];
        int alen = ASN1_STRING_length(aic->agentId);
        if (alen < 0 || alen > 256) {
            aic_set_err(x509_err, X509_V_ERR_AIC_POLICY_INVALID);
            goto out;
        }
        memcpy(agent_buf, ASN1_STRING_get0_data(aic->agentId), (size_t)alen);
        agent_buf[alen] = '\0';
        {
            int san_rc = aic_cert_spiffe_san(cert, spiffe_san, sizeof spiffe_san);
            if (san_rc < 0 ||
                (san_rc > 0 && !AIC_validate_spiffe_agent_id(spiffe_san, agent_buf))) {
                aic_set_err(x509_err, X509_V_ERR_AIC_POLICY_INVALID);
                goto out;
            }
        }
    }

    if ((flags & AIC_VERIFY_CHECK_SPKI) || (flags & AIC_VERIFY_VERIFY_DA)) {
        userCert = aic_find_principal(ctx, untrusted, aic->principalUid, flags, x509_err);
        if (userCert == NULL) {
            if (x509_err != NULL && *x509_err == X509_V_OK)
                *x509_err = X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND;
            goto out;
        }
    }

    /* The principal certificate is obtained via a trust callback/untrusted
     * lookup rather than the verified chain; still enforce its validity
     * window. Chain/revocation trust remains the callback's responsibility. */
    if (userCert != NULL) {
        time_t now = aic_verify_time(ctx, opts);
        const ASN1_TIME *nb = X509_get0_notBefore(userCert);
        const ASN1_TIME *na = X509_get0_notAfter(userCert);
        if (nb != NULL && X509_cmp_time(nb, &now) > 0) {
            aic_set_err(x509_err, X509_V_ERR_CERT_NOT_YET_VALID);
            goto out;
        }
        if (na != NULL && X509_cmp_time(na, &now) < 0) {
            aic_set_err(x509_err, X509_V_ERR_CERT_HAS_EXPIRED);
            goto out;
        }
    }

    if (flags & AIC_VERIFY_REQUIRE_PQC) {
        da = AIC_get_delegationAuthorization(aic);
        if (da == NULL || da->signatureAlgorithm == NULL
            || !AIC_is_pqc_signature_oid(da->signatureAlgorithm->algorithm)) {
            aic_set_err(x509_err, X509_V_ERR_AIC_POLICY_INVALID);
            goto out;
        }
        if (!aic_cert_outer_sig_is_pqc(cert) || !aic_cert_spki_is_pqc(cert)) {
            aic_set_err(x509_err, X509_V_ERR_AIC_POLICY_INVALID);
            goto out;
        }
        if (userCert != NULL
            && (!aic_cert_outer_sig_is_pqc(userCert)
                || !aic_cert_spki_is_pqc(userCert))) {
            aic_set_err(x509_err, X509_V_ERR_AIC_POLICY_INVALID);
            goto out;
        }
    }

    if (flags & AIC_VERIFY_VERIFY_DA) {
        da = AIC_get_delegationAuthorization(aic);
        {
            X509_PUBKEY *uspk = X509_get_X509_PUBKEY(userCert);
            X509_PUBKEY *aspk = X509_get_X509_PUBKEY(cert);
            unsigned char *uspki = NULL, *aspki = NULL;
            int uspki_len = 0, aspki_len = 0;
            int ok;
            if (uspk != NULL)
                uspki_len = i2d_X509_PUBKEY(uspk, &uspki);
            if (aspk != NULL)
                aspki_len = i2d_X509_PUBKEY(aspk, &aspki);
            ok = AIC_verify_da_spki(da, aic->principalUid, aic,
                                    uspki, uspki_len <= 0 ? 0 : (size_t)uspki_len,
                                    aspki, aspki_len <= 0 ? 0 : (size_t)aspki_len,
                                    NULL);
            OPENSSL_free(uspki);
            OPENSSL_free(aspki);
            if (!ok) {
                aic_set_err(x509_err, X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID);
                goto out;
            }
        }
    }

    if (flags & AIC_VERIFY_REPLAY) {
        da = AIC_get_delegationAuthorization(aic);
        if (da != NULL && da->nonce != NULL) {
            AIC_REPLAY_CTX *rcache = opts != NULL ? opts->replay : NULL;
            if (rcache == NULL && store != NULL)
                rcache = store->aic_replay;
            if (rcache == NULL || !AIC_replay_check(rcache, da->nonce->data, da->nonce->length)) {
                aic_set_err(x509_err, X509_V_ERR_AIC_REPLAY);
                goto out;
            }
        }
    }

    ret = 1;
out:
    AIC_free(aic);
    return ret;
}

int AIC_verify_chain_ctx(X509_STORE_CTX *ctx, X509 *cert, int critical,
                         unsigned int flags)
{
    AIC_VERIFY_OPTS opts;
    STACK_OF(X509) *untrusted;
    int verr = X509_V_OK;
    int rc;

    if (critical)
        flags |= AIC_VERIFY_DEFAULT;
    if (!critical && flags == 0)
        return 1;

    opts.flags = flags;
    opts.replay = NULL;
    opts.check_time = 0;
    untrusted = ctx != NULL ? X509_STORE_CTX_get0_untrusted(ctx) : NULL;
    rc = aic_verify_cert_core(cert, untrusted, ctx, &opts, &verr);
    if (rc == 1)
        return 1;
    if (rc < 0) {
        /* no AIC */
        if (flags & AIC_VERIFY_REQUIRE) {
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_AIC_MISSING);
            return 0;
        }
        return 1;
    }
    if (verr == X509_V_OK)
        verr = X509_V_ERR_AIC_EXTENSION_INVALID;
    X509_STORE_CTX_set_error(ctx, verr);
    return 0;
}
/*
 * ── X509_VERIFY_PARAM flags / store integration ───────────────────────────
 */

int X509_VERIFY_PARAM_set_aic_flags(X509_VERIFY_PARAM *param, unsigned int flags)
{
    if (param == NULL)
        return 0;
    if ((flags & ~AIC_VERIFY_ALL) != 0)
        return 0;
    param->aic_flags = flags;
    return 1;
}

unsigned int X509_VERIFY_PARAM_get_aic_flags(const X509_VERIFY_PARAM *param)
{
    if (param == NULL)
        return 0;
    return param->aic_flags;
}

int X509_STORE_set_aic_principal_cb(X509_STORE *store,
                                    AIC_principal_lookup_cb cb, void *arg)
{
    if (store == NULL)
        return 0;
    store->aic_principal_cb = cb;
    store->aic_principal_arg = arg;
    return 1;
}

int X509_STORE_set_aic_replay(X509_STORE *store, AIC_REPLAY_CTX *replay)
{
    if (store == NULL)
        return 0;
    store->aic_replay = replay;
    return 1;
}

/* Deprecated compatibility shim. AIC verification is integrated into
 * X509_verify_cert() when critical or flags are configured. */
int aic_verify_cb(int ok, X509_STORE_CTX *ctx)
{
    (void)ctx;
    return ok;
}

const char *AIC_openaic_version(void)
{
    return OPENAIC_OPENSSL_BASELINE "+aic";
}

