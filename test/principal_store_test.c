/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests the reference principal trust lookup helper (chain, CRL, OCSP).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/ocsp.h>
#include <openssl/aic.h>
#include "aick_principal.h"

static int failures = 0;
#define CHECK(c,m) do{ if(c){printf("ok:   %s\n",m);} else {printf("FAIL: %s\n",m); failures++; ERR_print_errors_fp(stdout);} }while(0)

static X509 *load_cert(const char *dir, const char *name)
{
    char path[1024];
    FILE *f;
    X509 *x;
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    f = fopen(path, "rb");
    if (f == NULL) return NULL;
    x = PEM_read_X509(f, NULL, NULL, NULL);
    fclose(f);
    return x;
}

static unsigned char *load_file(const char *dir, const char *name, long *len)
{
    char path[1024];
    FILE *f;
    unsigned char *buf;
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    f = fopen(path, "rb");
    if (f == NULL) return NULL;
    fseek(f, 0, SEEK_END);
    *len = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = malloc((size_t)*len);
    if (buf == NULL || fread(buf, 1, (size_t)*len, f) != (size_t)*len) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    return buf;
}

static EVP_PKEY *gen_ec_key(void)
{
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY *pk = NULL;
    if (kctx == NULL) return NULL;
    if (EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) <= 0
        || EVP_PKEY_keygen(kctx, &pk) <= 0)
        pk = NULL;
    EVP_PKEY_CTX_free(kctx);
    return pk;
}

static int add_ext(X509 *cert, int nid, const char *value)
{
    X509V3_CTX ctx;
    X509_EXTENSION *ex;
    int ok;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, cert, cert, NULL, NULL, 0);
    ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    if (ex == NULL) return 0;
    ok = X509_add_ext(cert, ex, -1);
    X509_EXTENSION_free(ex);
    return ok;
}

static X509 *make_ca(EVP_PKEY **pkey)
{
    EVP_PKEY *key = gen_ec_key();
    X509 *x = X509_new();
    X509_NAME *n;
    if (key == NULL || x == NULL) goto err;
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 7 * 86400);
    X509_set_pubkey(x, key);
    n = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC,
        (const unsigned char *)"principal-ca", -1, -1, 0);
    X509_NAME_add_entry_by_txt(n, "O", MBSTRING_ASC,
        (const unsigned char *)"acme", -1, -1, 0);
    X509_set_issuer_name(x, n);
    if (!add_ext(x, NID_basic_constraints, "critical,CA:TRUE")
        || !add_ext(x, NID_key_usage, "critical,keyCertSign,cRLSign")
        || X509_sign(x, key, EVP_sha256()) <= 0)
        goto err;
    *pkey = key;
    return x;
err:
    X509_free(x);
    EVP_PKEY_free(key);
    return NULL;
}

/* CA-signed principal cert carrying the same SPKI as the vector principal. */
static X509 *make_principal(X509 *src, X509 *ca, EVP_PKEY *ca_key)
{
    EVP_PKEY *pub = X509_get0_pubkey(src);
    X509 *x = X509_new();
    if (pub == NULL || x == NULL) goto err;
    ASN1_INTEGER_set(X509_get_serialNumber(x), 42);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 2 * 86400);
    if (!X509_set_pubkey(x, pub)) goto err;
    X509_set_subject_name(x, X509_get_subject_name(src));
    X509_set_issuer_name(x, X509_get_subject_name(ca));
    if (!add_ext(x, NID_basic_constraints, "critical,CA:FALSE")
        || X509_sign(x, ca_key, EVP_sha256()) <= 0)
        goto err;
    return x;
err:
    X509_free(x);
    return NULL;
}

static X509_CRL *make_crl(X509 *ca, EVP_PKEY *ca_key, long serial)
{
    X509_CRL *crl = X509_CRL_new();
    X509_REVOKED *rev = NULL;
    ASN1_INTEGER *s = NULL;
    ASN1_TIME *tm = NULL;
    if (crl == NULL) return NULL;
    X509_CRL_set_version(crl, 1);
    X509_CRL_set_issuer_name(crl, X509_get_subject_name(ca));
    tm = ASN1_TIME_new();
    if (tm == NULL) goto err;
    X509_gmtime_adj(tm, -3600);
    if (!X509_CRL_set1_lastUpdate(crl, tm)) goto err;
    X509_gmtime_adj(tm, 86400);
    if (!X509_CRL_set1_nextUpdate(crl, tm)) goto err;
    rev = X509_REVOKED_new();
    s = ASN1_INTEGER_new();
    if (rev == NULL || s == NULL || !ASN1_INTEGER_set(s, serial)
        || !X509_REVOKED_set_serialNumber(rev, s)
        || !X509_CRL_add0_revoked(crl, rev))
        goto err;
    rev = NULL;
    if (X509_CRL_sign(crl, ca_key, EVP_sha256()) <= 0) goto err;
    ASN1_TIME_free(tm);
    ASN1_INTEGER_free(s);
    return crl;
err:
    X509_REVOKED_free(rev);
    ASN1_INTEGER_free(s);
    ASN1_TIME_free(tm);
    X509_CRL_free(crl);
    return NULL;
}

static unsigned char *make_ocsp_der(X509 *ca, EVP_PKEY *ca_key, X509 *cert,
                                    int cert_status, long *outlen)
{
    OCSP_BASICRESP *bs = OCSP_BASICRESP_new();
    OCSP_CERTID *cid = NULL;
    OCSP_RESPONSE *resp = NULL;
    ASN1_TIME *thisu = NULL, *nextu = NULL;
    unsigned char *der = NULL;
    int len = 0;
    *outlen = 0;
    if (bs == NULL) return NULL;
    cid = OCSP_cert_to_id(NULL, cert, ca);
    thisu = ASN1_TIME_new();
    nextu = ASN1_TIME_new();
    if (cid == NULL || thisu == NULL || nextu == NULL)
        goto err;
    ASN1_TIME_set(thisu, time(NULL));
    ASN1_TIME_set(nextu, time(NULL) + 3600);
    if (OCSP_basic_add1_status(bs, cid, cert_status, 0,
            cert_status == V_OCSP_CERTSTATUS_REVOKED ? thisu : NULL,
            thisu, nextu) == NULL
        || !OCSP_basic_add1_cert(bs, ca)
        || OCSP_basic_sign(bs, ca, ca_key, EVP_sha256(), NULL, 0) <= 0)
        goto err;
    resp = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, bs);
    if (resp == NULL) goto err;
    len = i2d_OCSP_RESPONSE(resp, &der);
    if (len <= 0) {
        OPENSSL_free(der);
        der = NULL;
        goto err;
    }
    *outlen = len;
err:
    OCSP_RESPONSE_free(resp);
    OCSP_BASICRESP_free(bs);
    OCSP_CERTID_free(cid);
    ASN1_TIME_free(thisu);
    ASN1_TIME_free(nextu);
    return der;
}

int main(int argc, char **argv)
{
    const char *vd = argc > 1 ? argv[1] : "test/vectors/out";
    unsigned char *aic_der = NULL, *ocsp_good = NULL, *ocsp_revoked = NULL;
    long aic_len = 0, ocsp_good_len = 0, ocsp_revoked_len = 0;
    const unsigned char *p;
    AIC *aic = NULL;
    X509 *user = NULL, *ca = NULL, *principal = NULL;
    EVP_PKEY *ca_key = NULL;
    X509_CRL *crl = NULL;
    AICK_PRINCIPAL_STORE *store = NULL;

    aic_der = load_file(vd, "aic.der", &aic_len);
    p = aic_der;
    if (aic_der != NULL)
        aic = d2i_AIC(NULL, &p, aic_len);
    user = load_cert(vd, "user-principal.pem");
    ca = make_ca(&ca_key);
    principal = (user && ca && ca_key) ? make_principal(user, ca, ca_key) : NULL;
    CHECK(aic != NULL && user != NULL && ca != NULL && principal != NULL,
          "prepare AIC uid, CA and CA-signed principal");
    if (!(aic && user && ca && principal))
        goto end;

    store = aick_principal_store_new();
    CHECK(store != NULL && aick_principal_store_add_trust(store, ca) == 1
          && aick_principal_store_add_cert(store, principal) == 1,
          "build principal trust store");
    CHECK(aick_principal_lookup(NULL, aic->principalUid, store) == principal,
          "valid principal chain returns cert");
    /* CRL revocation of principal */
    crl = make_crl(ca, ca_key, 42);
    CHECK(crl != NULL && aick_principal_store_add_crl(store, crl) == 1
          && aick_principal_store_set_flags(store, X509_V_FLAG_CRL_CHECK) == 1,
          "add revoked principal CRL");
    CHECK(aick_principal_lookup(NULL, aic->principalUid, store) == NULL,
          "revoked principal rejected");

    /* OCSP good / revoked */
    ocsp_good = make_ocsp_der(ca, ca_key, principal,
                              V_OCSP_CERTSTATUS_GOOD, &ocsp_good_len);
    ocsp_revoked = make_ocsp_der(ca, ca_key, principal,
                                 V_OCSP_CERTSTATUS_REVOKED,
                                 &ocsp_revoked_len);
    CHECK(ocsp_good != NULL && ocsp_good_len > 0
          && ocsp_revoked != NULL && ocsp_revoked_len > 0,
          "build OCSP good/revoked responses");
    if (ocsp_good != NULL && ocsp_revoked != NULL) {
        AICK_PRINCIPAL_STORE *s2 = aick_principal_store_new();
        aick_principal_store_add_trust(s2, ca);
        aick_principal_store_add_cert(s2, principal);
        CHECK(aick_principal_store_set_ocsp_der(s2, ocsp_good,
                                                ocsp_good_len) == 1,
              "set OCSP response");
        CHECK(aick_principal_lookup(NULL, aic->principalUid, s2) == principal,
              "OCSP good principal accepted");
        CHECK(aick_principal_store_set_ocsp_der(s2, ocsp_revoked,
                                                ocsp_revoked_len) == 1,
              "replace OCSP response");
        CHECK(aick_principal_lookup(NULL, aic->principalUid, s2) == NULL,
              "OCSP revoked principal rejected");
        aick_principal_store_free(s2);
    }
end:
    aick_principal_store_free(store);
    X509_CRL_free(crl);
    X509_free(principal);
    X509_free(ca);
    X509_free(user);
    EVP_PKEY_free(ca_key);
    AIC_free(aic);
    free(aic_der);
    free(ocsp_good);
    free(ocsp_revoked);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
