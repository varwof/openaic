/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * End-to-end PQC + AIC TLS tests:
 *   - ML-KEM (X25519MLKEM768) key exchange group
 *   - ML-DSA-65 CA and agent certificate chain, verified during TLS
 *   - critical AIC extension with ML-DSA DA and AIC_VERIFY_REQUIRE_PQC
 *   - Composite ML-DSA DA verification during TLS (classical agent cert)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "aic_verify.h"

static int failures = 0;
#define CHECK(c,m) do{ if(c){printf("ok:   %s\n",m);} else {printf("FAIL: %s\n",m); failures++; ERR_print_errors_fp(stdout);} }while(0)

static X509 *load_cert(const char *p)
{
    FILE *f = fopen(p, "rb");
    X509 *x = f != NULL ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
    if (f != NULL)
        fclose(f);
    return x;
}

static EVP_PKEY *load_key(const char *p)
{
    FILE *f = fopen(p, "rb");
    EVP_PKEY *k = f != NULL ? PEM_read_PrivateKey(f, NULL, NULL, NULL) : NULL;
    if (f != NULL)
        fclose(f);
    return k;
}

static EVP_PKEY *make_key(int id)
{
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(id, NULL);
    EVP_PKEY *pk = NULL;
    if (kctx == NULL)
        return NULL;
    if (EVP_PKEY_keygen_init(kctx) <= 0)
        goto end;
    if (id == EVP_PKEY_RSA) {
        if (EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0)
            goto end;
    } else if (id == EVP_PKEY_EC) {
        if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx,
                NID_X9_62_prime256v1) <= 0)
            goto end;
    }
    if (EVP_PKEY_keygen(kctx, &pk) <= 0)
        pk = NULL;
end:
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
    if (ex == NULL)
        return 0;
    ok = X509_add_ext(cert, ex, -1);
    X509_EXTENSION_free(ex);
    return ok;
}

static int add_aic_ext(X509 *cert, const unsigned char *der, long derlen,
                       int critical)
{
    ASN1_OCTET_STRING *os = ASN1_OCTET_STRING_new();
    X509_EXTENSION *ex = NULL;
    int ok = 0;

    if (os == NULL || !ASN1_OCTET_STRING_set(os, der, (int)derlen))
        goto end;
    ex = X509_EXTENSION_create_by_NID(NULL, NID_AIC, critical, os);
    if (ex == NULL)
        goto end;
    ok = X509_add_ext(cert, ex, -1);
end:
    X509_EXTENSION_free(ex);
    ASN1_OCTET_STRING_free(os);
    return ok;
}

/* Make an X.509 cert with key. If issuer_cert is NULL, self-signed. */
static X509 *make_cert(EVP_PKEY *key, X509 *issuer_cert, EVP_PKEY *issuer_key,
                       const char *cn, int is_ca,
                       const unsigned char *aic_der, long aic_len)
{
    X509 *x = X509_new();
    X509_NAME *n;

    if (x == NULL)
        return NULL;
    ASN1_INTEGER_set(X509_get_serialNumber(x), 7);
    X509_gmtime_adj(X509_get_notBefore(x), -60);
    X509_gmtime_adj(X509_get_notAfter(x), 3600);
    X509_set_pubkey(x, key);
    n = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC,
                               (const unsigned char *)cn, -1, -1, 0);
    X509_NAME_add_entry_by_txt(n, "O", MBSTRING_ASC,
                               (const unsigned char *)"acme", -1, -1, 0);
    if (issuer_cert != NULL)
        X509_set_issuer_name(x, X509_get_subject_name(issuer_cert));
    else
        X509_set_issuer_name(x, n);
    if (is_ca) {
        if (!add_ext(x, NID_basic_constraints, "critical,CA:TRUE")
            || !add_ext(x, NID_key_usage, "critical,keyCertSign,cRLSign"))
            goto end;
    } else {
        if (!add_ext(x, NID_basic_constraints, "critical,CA:FALSE")
            || !add_ext(x, NID_key_usage, "critical,digitalSignature"))
            goto end;
    }
    if (aic_der != NULL && !add_aic_ext(x, aic_der, aic_len, 1))
        goto end;
    if (X509_sign(x, issuer_key != NULL ? issuer_key : key, NULL) <= 0)
        goto end;
    return x;
end:
    X509_free(x);
    return NULL;
}

static unsigned char *get_aic_der(const char *path, long *len)
{
    X509 *cert = load_cert(path);
    X509_EXTENSION *ext = NULL;
    ASN1_OCTET_STRING *os = NULL;
    unsigned char *der = NULL;
    int idx;

    *len = 0;
    if (cert == NULL)
        return NULL;
    idx = X509_get_ext_by_NID(cert, NID_AIC, -1);
    if (idx >= 0)
        ext = X509_get_ext(cert, idx);
    if (ext != NULL)
        os = X509_EXTENSION_get_data(ext);
    if (os != NULL) {
        *len = ASN1_STRING_length(os);
        der = malloc((size_t)*len);
        if (der != NULL)
            memcpy(der, ASN1_STRING_get0_data(os), (size_t)*len);
    }
    X509_free(cert);
    return der;
}

static X509 *g_cb_cert = NULL;
static X509 *principal_cb(X509_STORE_CTX *ctx, const AIC_PRINCIPALUID *uid,
                          void *arg)
{
    (void)ctx;
    (void)uid;
    (void)arg;
    return g_cb_cert;
}

static int do_handshake_ex(SSL_CTX *sctx, SSL_CTX *cctx, long *c_verify,
                           long *s_verify, char *group, size_t glen)
{
    SSL *ss = SSL_new(sctx), *cs = SSL_new(cctx);
    BIO *sio = NULL, *cio = NULL;
    int rc = 0;

    if (group != NULL && glen > 0)
        group[0] = '\0';
    if (c_verify != NULL)
        *c_verify = -1;
    if (s_verify != NULL)
        *s_verify = -1;
    BIO_new_bio_pair(&sio, 0, &cio, 0);
    SSL_set_bio(ss, sio, sio);
    SSL_set_bio(cs, cio, cio);
    SSL_set_connect_state(cs);
    SSL_set_accept_state(ss);
    for (int i = 0; i < 40; i++) {
        int r1 = SSL_do_handshake(cs);
        int r2 = SSL_do_handshake(ss);
        if (SSL_is_init_finished(cs) && SSL_is_init_finished(ss)) {
            rc = 1;
            break;
        }
        if (r1 < 0) {
            int e = SSL_get_error(cs, r1);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                break;
        }
        if (r2 < 0) {
            int e = SSL_get_error(ss, r2);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                break;
        }
    }
    if (c_verify != NULL)
        *c_verify = SSL_get_verify_result(cs);
    if (s_verify != NULL)
        *s_verify = SSL_get_verify_result(ss);
    if (group != NULL && glen > 0) {
        const char *g = SSL_get0_group_name(ss);
        if (g != NULL)
            snprintf(group, glen, "%s", g);
    }
    SSL_free(ss);
    SSL_free(cs);
    return rc;
}

static void use_mlkem_group(SSL_CTX *ctx)
{
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
}

int main(int argc, char **argv)
{
    const char *vd = argc > 1 ? argv[1] : "test/vectors/out";
    char path[1024];
    long dlen = 0;
    unsigned char *aic_der = NULL;
    X509 *principal = NULL, *ca = NULL, *leaf = NULL;
    EVP_PKEY *ca_key = NULL, *leaf_key = NULL;
    long cvr = -1, svr = -1;
    char group[64];
    SSL_CTX *sctx = NULL, *cctx = NULL;

    snprintf(path, sizeof(path), "%s/aic-mldsa-requirepqc.pem", vd);
    aic_der = get_aic_der(path, &dlen);
    snprintf(path, sizeof(path), "%s/user-principal-mldsa.pem", vd);
    principal = load_cert(path);
    CHECK(aic_der != NULL && dlen > 0, "extract ML-DSA AIC DER");
    CHECK(principal != NULL, "load ML-DSA principal cert");
    if (aic_der == NULL || principal == NULL)
        goto cleanup;

    ca_key = make_key(EVP_PKEY_ML_DSA_65);
    leaf_key = make_key(EVP_PKEY_ML_DSA_65);
    CHECK(ca_key != NULL && leaf_key != NULL, "generate ML-DSA-65 keys");
    if (ca_key == NULL || leaf_key == NULL)
        goto cleanup;
    ca = make_cert(ca_key, NULL, NULL, "PQC-MLDSA-CA", 1, NULL, 0);
    CHECK(ca != NULL, "make ML-DSA CA cert");
    if (ca == NULL)
        goto cleanup;
    leaf = make_cert(leaf_key, ca, ca_key, "localhost", 0, aic_der, dlen);
    CHECK(leaf != NULL, "make ML-DSA leaf cert with critical AIC");

    /* Positive: ML-KEM group + ML-DSA chain + ML-DSA DA + RequirePQC. */
    sctx = SSL_CTX_new(TLS_server_method());
    cctx = SSL_CTX_new(TLS_client_method());
    use_mlkem_group(sctx);
    use_mlkem_group(cctx);
    CHECK(SSL_CTX_use_certificate(sctx, leaf) == 1, "ML-DSA server cert");
    CHECK(SSL_CTX_use_PrivateKey(sctx, leaf_key) == 1, "ML-DSA server key");
    CHECK(SSL_CTX_check_private_key(sctx) == 1, "ML-DSA key matches");
    SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), ca);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(cctx), "localhost", 0);
    g_cb_cert = principal;
    X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(cctx),
                                    principal_cb, NULL);
    SSL_CTX_set_aic_verify(cctx,
        AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE_PQC);
    CHECK(do_handshake_ex(sctx, cctx, &cvr, &svr, group, sizeof(group)) == 1,
          "PQC TLS handshake succeeds (ML-DSA chain + critical AIC)");
    CHECK(cvr == X509_V_OK, "PQC TLS verify result ok");
    CHECK(strcmp(group, "X25519MLKEM768") == 0,
          "PQC TLS negotiated X25519MLKEM768");
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    sctx = cctx = NULL;

    /* Negative: RequirePQC rejects a classical chain over ML-KEM. */
    {
        X509 *classic = NULL, *cprincipal = NULL;
        EVP_PKEY *ckey = NULL;
        char p1[1024], p2[1024];
        snprintf(p1, sizeof(p1), "%s/aic-good.pem", vd);
        snprintf(p2, sizeof(p2), "%s/user-principal.pem", vd);
        classic = load_cert(p1);
        cprincipal = load_cert(p2);
        snprintf(p1, sizeof(p1), "%s/aic-good-key.pem", vd);
        ckey = load_key(p1);
        if (classic && cprincipal && ckey) {
            sctx = SSL_CTX_new(TLS_server_method());
            cctx = SSL_CTX_new(TLS_client_method());
            use_mlkem_group(sctx);
            use_mlkem_group(cctx);
            SSL_CTX_use_certificate(sctx, classic);
            SSL_CTX_use_PrivateKey(sctx, ckey);
            SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
            X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), classic);
            SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
            X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(cctx), "localhost", 0);
            g_cb_cert = cprincipal;
            X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(cctx),
                                            principal_cb, NULL);
            SSL_CTX_set_aic_verify(cctx,
                AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE_PQC);
            CHECK(do_handshake_ex(sctx, cctx, &cvr, &svr, group,
                                  sizeof(group)) == 0,
                  "RequirePQC rejects classical cert over ML-KEM");
            CHECK(cvr == X509_V_ERR_AIC_POLICY_INVALID,
                  "RequirePQC classical failure is AIC_POLICY_INVALID");
            SSL_CTX_free(sctx);
            SSL_CTX_free(cctx);
            sctx = cctx = NULL;
        } else {
            CHECK(0, "load classical AIC TLS certs");
        }
        X509_free(classic);
        X509_free(cprincipal);
        EVP_PKEY_free(ckey);
    }

    /* Negative: tampered ML-DSA DA in critical AIC fails in TLS. */
    {
        long tdlen = 0;
        unsigned char *tder;
        X509 *tleaf;
        char tp[1024];
        snprintf(tp, sizeof(tp), "%s/aic-mldsa-tampered.pem", vd);
        tder = get_aic_der(tp, &tdlen);
        tleaf = tder ? make_cert(leaf_key, ca, ca_key, "localhost", 0,
                                 tder, tdlen) : NULL;
        if (tleaf != NULL) {
            sctx = SSL_CTX_new(TLS_server_method());
            cctx = SSL_CTX_new(TLS_client_method());
            use_mlkem_group(sctx);
            use_mlkem_group(cctx);
            SSL_CTX_use_certificate(sctx, tleaf);
            SSL_CTX_use_PrivateKey(sctx, leaf_key);
            SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
            X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), ca);
            SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
            X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(cctx), "localhost", 0);
            g_cb_cert = principal;
            X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(cctx),
                                            principal_cb, NULL);
            SSL_CTX_set_aic_verify(cctx,
                AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE_PQC);
            CHECK(do_handshake_ex(sctx, cctx, &cvr, &svr, group,
                                  sizeof(group)) == 0,
                  "tampered PQC AIC fails TLS handshake");
            CHECK(cvr == X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID,
                  "tampered PQC AIC gives delegation signature invalid");
            SSL_CTX_free(sctx);
            SSL_CTX_free(cctx);
            sctx = cctx = NULL;
        }
        X509_free(tleaf);
        free(tder);
    }

    /* Composite ML-DSA DA during TLS (classical agent certificate). */
    {
        long cdlen = 0;
        unsigned char *cder;
        X509 *cprincipal = NULL, *ccert = NULL;
        EVP_PKEY *ckey = make_key(EVP_PKEY_EC);
        char p1[1024], p2[1024];
        snprintf(p1, sizeof(p1), "%s/aic-comp-MLDSA65-ECDSA-P256-SHA512.pem", vd);
        snprintf(p2, sizeof(p2), "%s/user-principal-comp-MLDSA65-ECDSA-P256-SHA512.pem", vd);
        cder = get_aic_der(p1, &cdlen);
        cprincipal = load_cert(p2);
        ccert = (cder && ckey) ? make_cert(ckey, NULL, NULL, "localhost", 0,
                                           cder, cdlen) : NULL;
        if (ccert && cprincipal) {
            sctx = SSL_CTX_new(TLS_server_method());
            cctx = SSL_CTX_new(TLS_client_method());
            use_mlkem_group(sctx);
            use_mlkem_group(cctx);
            SSL_CTX_use_certificate(sctx, ccert);
            SSL_CTX_use_PrivateKey(sctx, ckey);
            SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
            X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), ccert);
            SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
            X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(cctx), "localhost", 0);
            g_cb_cert = cprincipal;
            X509_STORE_set_aic_principal_cb(SSL_CTX_get_cert_store(cctx),
                                            principal_cb, NULL);
            SSL_CTX_set_aic_verify(cctx, AIC_VERIFY_DEFAULT);
            CHECK(do_handshake_ex(sctx, cctx, &cvr, &svr, group,
                                  sizeof(group)) == 1,
                  "TLS succeeds with Composite ML-DSA DA");
            CHECK(cvr == X509_V_OK, "Composite ML-DSA DA TLS verify ok");
            SSL_CTX_set_aic_verify(cctx,
                AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE_PQC);
            CHECK(do_handshake_ex(sctx, cctx, &cvr, &svr, group,
                                  sizeof(group)) == 0,
                  "RequirePQC rejects classical agent with Composite DA");
            CHECK(cvr == X509_V_ERR_AIC_POLICY_INVALID,
                  "RequirePQC Composite-on-classical gives POLICY_INVALID");
            SSL_CTX_free(sctx);
            SSL_CTX_free(cctx);
            sctx = cctx = NULL;
        } else {
            CHECK(0, "prepare Composite ML-DSA TLS certs");
        }
        X509_free(ccert);
        X509_free(cprincipal);
        EVP_PKEY_free(ckey);
        free(cder);
    }

cleanup:
    if (sctx != NULL) SSL_CTX_free(sctx);
    if (cctx != NULL) SSL_CTX_free(cctx);
    g_cb_cert = NULL;
    X509_free(leaf);
    X509_free(ca);
    X509_free(principal);
    EVP_PKEY_free(leaf_key);
    EVP_PKEY_free(ca_key);
    free(aic_der);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
