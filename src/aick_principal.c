/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "aick_principal.h"

#include <openssl/evp.h>
#include <openssl/objects.h>

struct aick_principal_store_st {
    X509_STORE *store;
    STACK_OF(X509) *trusted;
    STACK_OF(X509) *certs;
    OCSP_RESPONSE *ocsp;
    unsigned long flags;
};

AICK_PRINCIPAL_STORE *aick_principal_store_new(void)
{
    AICK_PRINCIPAL_STORE *s = calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    s->store = X509_STORE_new();
    s->trusted = sk_X509_new_null();
    s->certs = sk_X509_new_null();
    if (s->store == NULL || s->trusted == NULL || s->certs == NULL) {
        aick_principal_store_free(s);
        return NULL;
    }
    return s;
}

void aick_principal_store_free(AICK_PRINCIPAL_STORE *store)
{
    if (store == NULL)
        return;
    X509_STORE_free(store->store);
    sk_X509_pop_free(store->trusted, X509_free);
    sk_X509_pop_free(store->certs, X509_free);
    OCSP_RESPONSE_free(store->ocsp);
    free(store);
}

int aick_principal_store_add_trust(AICK_PRINCIPAL_STORE *store, X509 *cert)
{
    if (store == NULL || cert == NULL)
        return 0;
    if (X509_STORE_add_cert(store->store, cert) <= 0)
        return 0;
    if (!X509_up_ref(cert) || !sk_X509_push(store->trusted, cert)) {
        X509_free(cert);
        return 0;
    }
    return 1;
}

int aick_principal_store_add_cert(AICK_PRINCIPAL_STORE *store, X509 *cert)
{
    if (store == NULL || cert == NULL || !X509_up_ref(cert))
        return 0;
    if (!sk_X509_push(store->certs, cert)) {
        X509_free(cert);
        return 0;
    }
    return 1;
}

int aick_principal_store_add_crl(AICK_PRINCIPAL_STORE *store, X509_CRL *crl)
{
    if (store == NULL || crl == NULL)
        return 0;
    return X509_STORE_add_crl(store->store, crl) > 0 ? 1 : 0;
}

int aick_principal_store_set_flags(AICK_PRINCIPAL_STORE *store,
                                   unsigned long flags)
{
    if (store == NULL)
        return 0;
    store->flags = flags;
    return X509_STORE_set_flags(store->store, flags) > 0 ? 1 : 0;
}

int aick_principal_store_set_ocsp_der(AICK_PRINCIPAL_STORE *store,
                                      const unsigned char *der, long len)
{
    const unsigned char *p = der;
    OCSP_RESPONSE *resp;
    if (store == NULL || der == NULL || len <= 0)
        return 0;
    resp = d2i_OCSP_RESPONSE(NULL, &p, len);
    if (resp == NULL || p != der + len) {
        OCSP_RESPONSE_free(resp);
        return 0;
    }
    OCSP_RESPONSE_free(store->ocsp);
    store->ocsp = resp;
    return 1;
}

static int principal_spki_matches(const X509 *cert, const AIC_PRINCIPALUID *uid)
{
    const ASN1_OBJECT *obj = NULL;
    const EVP_MD *md = NULL;
    unsigned char *spki = NULL;
    int spki_len;
    unsigned char mdout[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    X509_PUBKEY *xp;
    int ok = 0;

    if (cert == NULL || uid == NULL || uid->keyHash == NULL
        || uid->hashAlgo == NULL)
        return 0;
    X509_ALGOR_get0(&obj, NULL, NULL, uid->hashAlgo);
    if (obj == NULL)
        return 0;
    md = EVP_get_digestbynid(OBJ_obj2nid(obj));
    if (md == NULL)
        return 0;
    xp = X509_get_X509_PUBKEY(cert);
    if (xp == NULL)
        return 0;
    spki_len = i2d_X509_PUBKEY(xp, &spki);
    if (spki_len > 0
        && EVP_Digest(spki, (size_t)spki_len, mdout, &mdlen, md, NULL) == 1
        && (size_t)ASN1_STRING_length(uid->keyHash) == (size_t)mdlen
        && memcmp(ASN1_STRING_get0_data(uid->keyHash), mdout, mdlen) == 0)
        ok = 1;
    OPENSSL_free(spki);
    return ok;
}

static int principal_chain_ok(AICK_PRINCIPAL_STORE *s, X509 *cert,
                              X509_STORE_CTX *outer)
{
    X509_STORE_CTX *c = X509_STORE_CTX_new();
    int ok = 0;

    if (c == NULL)
        return 0;
    if (X509_STORE_CTX_init(c, s->store, cert, NULL) != 1)
        goto end;
    if (outer != NULL) {
        X509_VERIFY_PARAM *op = X509_STORE_CTX_get0_param(outer);
        if (op != NULL
            && (X509_VERIFY_PARAM_get_flags(op) & X509_V_FLAG_USE_CHECK_TIME) != 0)
            X509_VERIFY_PARAM_set_time(X509_STORE_CTX_get0_param(c),
                                       X509_VERIFY_PARAM_get_time(op));
    }
    if (s->flags != 0)
        X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(c), s->flags);
    ok = X509_verify_cert(c) == 1;
end:
    X509_STORE_CTX_free(c);
    return ok;
}

static int principal_ocsp_ok(AICK_PRINCIPAL_STORE *s, X509 *cert)
{
    OCSP_BASICRESP *bs = NULL;
    OCSP_CERTID *cid = NULL;
    X509 *issuer = NULL;
    ASN1_GENERALIZEDTIME *rev = NULL, *thisupd = NULL, *nextupd = NULL;
    int status = 0, reason = 0, i, ok = 0;

    if (s->ocsp == NULL)
        return 1;
    if (OCSP_response_status(s->ocsp) != OCSP_RESPONSE_STATUS_SUCCESSFUL)
        return 0;
    bs = OCSP_response_get1_basic(s->ocsp);
    if (bs == NULL)
        return 0;
    if (OCSP_basic_verify(bs, NULL, s->store, 0) <= 0)
        goto end;
    for (i = 0; i < sk_X509_num(s->trusted); i++) {
        X509 *cand = sk_X509_value(s->trusted, i);
        if (X509_check_issued(cand, cert) == X509_V_OK) {
            issuer = cand;
            break;
        }
    }
    if (issuer == NULL)
        goto end;
    cid = OCSP_cert_to_id(NULL, cert, issuer);
    if (cid == NULL
        || !OCSP_resp_find_status(bs, cid, &status, &reason, &rev,
                                  &thisupd, &nextupd)
        || !OCSP_check_validity(thisupd, nextupd, 300, -1)
        || status != V_OCSP_CERTSTATUS_GOOD)
        goto end;
    ok = 1;
end:
    OCSP_CERTID_free(cid);
    OCSP_BASICRESP_free(bs);
    return ok;
}

X509 *aick_principal_lookup(X509_STORE_CTX *ctx, const AIC_PRINCIPALUID *uid,
                            void *arg)
{
    AICK_PRINCIPAL_STORE *s = arg;
    int i;

    if (s == NULL || uid == NULL)
        return NULL;
    for (i = 0; i < sk_X509_num(s->certs); i++) {
        X509 *cert = sk_X509_value(s->certs, i);
        if (!principal_spki_matches(cert, uid))
            continue;
        if (!principal_chain_ok(s, cert, ctx))
            continue;
        if (!principal_ocsp_ok(s, cert))
            continue;
        return cert;
    }
    return NULL;
}
