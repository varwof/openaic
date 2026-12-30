/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Certificate lifecycle checks around AIC: CA-signed AIC leaf, CRL
 * revocation, and principal certificate validity windows.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>
#include <openssl/aic.h>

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
        (const unsigned char *)"lifecycle-ca", -1, -1, 0);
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

static X509 *make_leaf(EVP_PKEY *ca_key, X509 *ca,
                       const unsigned char *aic_der, long aic_len)
{
    EVP_PKEY *key = gen_ec_key();
    X509 *x = X509_new();
    X509_NAME *n;
    ASN1_OCTET_STRING *os = NULL;
    X509_EXTENSION *ex = NULL;
    if (key == NULL || x == NULL) goto err;
    ASN1_INTEGER_set(X509_get_serialNumber(x), 2);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 2 * 86400);
    X509_set_pubkey(x, key);
    n = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC,
        (const unsigned char *)"agent-lifecycle", -1, -1, 0);
    X509_NAME_add_entry_by_txt(n, "O", MBSTRING_ASC,
        (const unsigned char *)"acme", -1, -1, 0);
    X509_set_issuer_name(x, X509_get_subject_name(ca));
    if (!add_ext(x, NID_basic_constraints, "critical,CA:FALSE")
        || !add_ext(x, NID_key_usage, "critical,digitalSignature"))
        goto err;
    os = ASN1_OCTET_STRING_new();
    if (os == NULL || !ASN1_OCTET_STRING_set(os, aic_der, (int)aic_len))
        goto err;
    ex = X509_EXTENSION_create_by_NID(NULL, NID_AIC, 1, os);
    if (ex == NULL || !X509_add_ext(x, ex, -1))
        goto err;
    if (X509_sign(x, ca_key, EVP_sha256()) <= 0)
        goto err;
    ASN1_OCTET_STRING_free(os);
    X509_EXTENSION_free(ex);
    EVP_PKEY_free(key);
    return x;
err:
    ASN1_OCTET_STRING_free(os);
    X509_EXTENSION_free(ex);
    X509_free(x);
    EVP_PKEY_free(key);
    return NULL;
}

/* Build a principal cert with the same SPKI as src but custom validity. */
static X509 *make_principal_window(X509 *src, long nb_offset, long na_offset)
{
    EVP_PKEY *pub = X509_get0_pubkey(src);
    EVP_PKEY *signer = gen_ec_key();
    X509 *x = X509_new();
    if (pub == NULL || signer == NULL || x == NULL) goto err;
    ASN1_INTEGER_set(X509_get_serialNumber(x), 99);
    X509_gmtime_adj(X509_getm_notBefore(x), nb_offset);
    X509_gmtime_adj(X509_getm_notAfter(x), na_offset);
    if (!X509_set_pubkey(x, pub)) goto err;
    X509_set_subject_name(x, X509_get_subject_name(src));
    X509_set_issuer_name(x, X509_get_subject_name(src));
    if (X509_sign(x, signer, EVP_sha256()) <= 0) goto err;
    EVP_PKEY_free(signer);
    return x;
err:
    EVP_PKEY_free(signer);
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


static int verify_chain(X509_STORE *store, X509 *leaf, X509 *principal,
                        X509_CRL *crl, int *err_out)
{
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    int rc = 0;

    *err_out = X509_V_OK;
    if (ctx == NULL || untrusted == NULL) goto end;
    if (principal != NULL)
        sk_X509_push(untrusted, principal);
    if (crl != NULL) {
        X509_STORE_add_crl(store, crl);
        X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK);
    }
    if (!X509_STORE_CTX_init(ctx, store, leaf, untrusted)) goto end;
    X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx),
                                    AIC_VERIFY_DEFAULT);
    if (crl != NULL)
        X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx),
                                    X509_V_FLAG_CRL_CHECK);
    rc = X509_verify_cert(ctx);
    *err_out = X509_STORE_CTX_get_error(ctx);
    X509_STORE_CTX_cleanup(ctx);
end:
    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
    return rc;
}

int main(int argc, char **argv)
{
    const char *vd = argc > 1 ? argv[1] : "test/vectors/out";
    X509 *ca = NULL, *leaf = NULL, *principal = NULL, *expired = NULL, *future = NULL;
    EVP_PKEY *ca_key = NULL;
    X509_CRL *crl = NULL;
    X509_STORE *store = NULL;
    unsigned char *aic_der = NULL;
    long aic_len = 0;
    int err = 0, rc;

    aic_der = load_file(vd, "aic.der", &aic_len);
    principal = load_cert(vd, "user-principal.pem");
    ca = make_ca(&ca_key);
    leaf = (aic_der && ca_key && ca)
        ? make_leaf(ca_key, ca, aic_der, aic_len) : NULL;
    CHECK(aic_der != NULL && principal != NULL, "load AIC DER and principal");
    CHECK(ca != NULL && ca_key != NULL && leaf != NULL,
          "build CA and AIC leaf certificate");
    if (ca == NULL || leaf == NULL || principal == NULL)
        goto cleanup;

    store = X509_STORE_new();
    CHECK(store != NULL && X509_STORE_add_cert(store, ca) == 1,
          "trust lifecycle CA");
    if (store == NULL)
        goto cleanup;

    rc = verify_chain(store, leaf, principal, NULL, &err);
    CHECK(rc == 1 && err == X509_V_OK,
          "AIC chain verifies with valid principal");

    crl = make_crl(ca, ca_key, 2);
    CHECK(crl != NULL, "build CRL revoking leaf serial");
    if (crl != NULL) {
        /* fresh store to avoid stale CRL flags from the first run */
        X509_STORE_free(store);
        store = X509_STORE_new();
        X509_STORE_add_cert(store, ca);
        rc = verify_chain(store, leaf, principal, crl, &err);
        CHECK(rc == 0 && err == X509_V_ERR_CERT_REVOKED,
              "revoked AIC leaf rejected with CERT_REVOKED");
    }

    /* Principal validity window is enforced even though principal lookup is
     * outside the verified chain. */
    expired = make_principal_window(principal, -7200, -3600);
    future = make_principal_window(principal, 3600, 7200);
    CHECK(expired != NULL && future != NULL, "build principal validity variants");
    if (expired != NULL && future != NULL) {
        X509_STORE_free(store);
        store = X509_STORE_new();
        X509_STORE_add_cert(store, ca);
        rc = verify_chain(store, leaf, expired, NULL, &err);
        CHECK(rc == 0 && err == X509_V_ERR_CERT_HAS_EXPIRED,
              "expired principal rejected with CERT_HAS_EXPIRED");
        rc = verify_chain(store, leaf, future, NULL, &err);
        CHECK(rc == 0 && err == X509_V_ERR_CERT_NOT_YET_VALID,
              "future principal rejected with CERT_NOT_YET_VALID");
    }

cleanup:
    X509_STORE_free(store);
    X509_CRL_free(crl);
    X509_free(expired);
    X509_free(future);
    X509_free(leaf);
    X509_free(ca);
    X509_free(principal);
    EVP_PKEY_free(ca_key);
    free(aic_der);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
