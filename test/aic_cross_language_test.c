/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * Cross-language AIC/PQC interoperability vectors shared with the Java/.NET
 * SDKs: ML-DSA-65 certificate chain + CSR and Composite ML-DSA self-signed
 * certificates produced by Go and .NET.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/aic.h>

#include <cJSON.h>

static int failures = 0;
#define CHECK(c,m) do{ if(c){printf("ok:   %s\n",m);} else {printf("FAIL: %s\n",m); failures++;} }while(0)

static const char *jstr(const cJSON *o, const char *k)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    return (v != NULL && cJSON_IsString(v)) ? v->valuestring : NULL;
}

static unsigned char *load_file(const char *path, long *len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    if (f == NULL)
        return NULL;
    fseek(f, 0, SEEK_END);
    *len = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = malloc((size_t)*len + 1);
    if (buf != NULL) {
        if (fread(buf, 1, (size_t)*len, f) != (size_t)*len) {
            free(buf);
            buf = NULL;
        } else {
            buf[*len] = 0;
        }
    }
    fclose(f);
    return buf;
}

static unsigned char *b64decode(const char *s, long *outlen)
{
    size_t n = s != NULL ? strlen(s) : 0;
    size_t pad = 0;
    unsigned char *buf;
    int r;

    *outlen = 0;
    if (n == 0 || n % 4 != 0)
        return NULL;
    buf = malloc((n / 4) * 3 + 3);
    if (buf == NULL)
        return NULL;
    r = EVP_DecodeBlock(buf, (const unsigned char *)s, (int)n);
    if (r < 0) {
        free(buf);
        return NULL;
    }
    while (n > 0 && s[n - 1] == '=') {
        pad++;
        n--;
    }
    *outlen = (long)r - (long)pad;
    return buf;
}

static int spki_equals(X509_PUBKEY *xp, const unsigned char *want, long wlen)
{
    unsigned char *der = NULL;
    int n, eq = 0;

    if (xp == NULL)
        return 0;
    n = i2d_X509_PUBKEY(xp, &der);
    if (n > 0 && n == wlen && memcmp(der, want, (size_t)wlen) == 0)
        eq = 1;
    OPENSSL_free(der);
    return eq;
}

static void test_pqc(const char *dir)
{
    char path[1024];
    long len = 0;
    unsigned char *raw, *ca_der = NULL, *leaf_der = NULL, *csr_der = NULL;
    unsigned char *ca_spki = NULL, *leaf_spki = NULL;
    long ca_len = 0, leaf_len = 0, csr_len = 0, ca_spki_len = 0, leaf_spki_len = 0;
    cJSON *doc;
    const unsigned char *p;
    X509 *ca = NULL, *leaf = NULL;
    X509_REQ *req = NULL;
    EVP_PKEY *capub = NULL, *leafpub = NULL, *reqpub = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    struct tm tm;
    time_t when;

    snprintf(path, sizeof(path), "%s/pqc-interop.json", dir);
    raw = load_file(path, &len);
    doc = raw != NULL ? cJSON_ParseWithLength((const char *)raw, (size_t)len) : NULL;
    CHECK(doc != NULL, "load pqc-interop.json");
    free(raw);
    if (doc == NULL)
        return;

    CHECK(strcmp(jstr(doc, "producer") ?: "", "go") == 0, "pqc producer is go");
    CHECK(strcmp(jstr(doc, "alg") ?: "", "ML-DSA-65") == 0, "pqc alg is ML-DSA-65");

    ca_der = b64decode(jstr(doc, "ca_cert_b64"), &ca_len);
    leaf_der = b64decode(jstr(doc, "leaf_cert_b64"), &leaf_len);
    csr_der = b64decode(jstr(doc, "csr_b64"), &csr_len);
    ca_spki = b64decode(jstr(doc, "ca_spki_b64"), &ca_spki_len);
    leaf_spki = b64decode(jstr(doc, "leaf_spki_b64"), &leaf_spki_len);
    CHECK(ca_der && leaf_der && csr_der && ca_spki && leaf_spki, "decode pqc vector blobs");
    if (!(ca_der && leaf_der && csr_der && ca_spki && leaf_spki))
        goto end;

    p = ca_der;
    ca = d2i_X509(NULL, &p, ca_len);
    p = leaf_der;
    leaf = d2i_X509(NULL, &p, leaf_len);
    p = csr_der;
    req = d2i_X509_REQ(NULL, &p, csr_len);
    CHECK(ca && leaf && req, "parse CA/leaf/CSR");

    CHECK(spki_equals(X509_get_X509_PUBKEY(ca), ca_spki, ca_spki_len),
          "CA SPKI matches vector");
    CHECK(spki_equals(X509_get_X509_PUBKEY(leaf), leaf_spki, leaf_spki_len),
          "leaf SPKI matches vector");
    CHECK(spki_equals(X509_REQ_get_X509_PUBKEY(req), leaf_spki, leaf_spki_len),
          "CSR SPKI matches leaf");

    capub = X509_get0_pubkey(ca);
    leafpub = X509_get0_pubkey(leaf);
    reqpub = X509_REQ_get0_pubkey(req);
    CHECK(capub && leafpub && X509_verify(leaf, capub) == 1,
          "ML-DSA leaf signature verifies under CA");
    CHECK(reqpub && X509_REQ_verify(req, reqpub) == 1,
          "ML-DSA CSR self-signature verifies");

    store = X509_STORE_new();
    ctx = X509_STORE_CTX_new();
    if (store != NULL && ctx != NULL && X509_STORE_add_cert(store, ca) == 1
        && X509_STORE_CTX_init(ctx, store, leaf, NULL) == 1) {
        memset(&tm, 0, sizeof(tm));
        if (jstr(doc, "now") != NULL
            && strptime(jstr(doc, "now"), "%Y-%m-%dT%H:%M:%SZ", &tm) != NULL) {
            when = timegm(&tm);
            X509_VERIFY_PARAM_set_time(X509_STORE_CTX_get0_param(ctx), when);
        }
        CHECK(X509_verify_cert(ctx) == 1, "ML-DSA chain verifies at vector time");
        X509_STORE_CTX_cleanup(ctx);
    } else {
        CHECK(0, "init ML-DSA chain verification");
    }

end:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_REQ_free(req);
    X509_free(leaf);
    X509_free(ca);
    free(ca_der); free(leaf_der); free(csr_der);
    free(ca_spki); free(leaf_spki);
    cJSON_Delete(doc);
}

static void test_composite(const char *dir)
{
    char path[1024];
    long len = 0;
    unsigned char *raw;
    cJSON *doc, *vecs;
    int count = 0, saw_go = 0, saw_dotnet = 0;

    snprintf(path, sizeof(path), "%s/composite-interop.json", dir);
    raw = load_file(path, &len);
    doc = raw != NULL ? cJSON_ParseWithLength((const char *)raw, (size_t)len) : NULL;
    CHECK(doc != NULL, "load composite-interop.json");
    free(raw);
    if (doc == NULL)
        return;
    vecs = cJSON_GetObjectItemCaseSensitive(doc, "vectors");
    if (!cJSON_IsArray(vecs)) {
        CHECK(0, "composite vectors array");
        cJSON_Delete(doc);
        return;
    }
    for (const cJSON *v = vecs->child; v != NULL; v = v->next) {
        const char *producer = jstr(v, "producer");
        const char *alg = jstr(v, "alg");
        const char *oid = jstr(v, "oid");
        long spki_len = 0, sig_len = 0, cert_len = 0;
        unsigned char *spki = b64decode(jstr(v, "spki_b64"), &spki_len);
        unsigned char *sig = b64decode(jstr(v, "sig_b64"), &sig_len);
        unsigned char *cert_der = b64decode(jstr(v, "cert_b64"), &cert_len);
        const unsigned char *p;
        X509 *cert = NULL;
        char oidbuf[128] = "";
        const X509_ALGOR *sigalg = NULL;
        const ASN1_OBJECT *sigobj = NULL;

        (void)sig; (void)sig_len;
        if (spki && cert_der) {
            p = cert_der;
            cert = d2i_X509(NULL, &p, cert_len);
        }
        if (cert != NULL) {
            X509_get0_signature(NULL, &sigalg, cert);
            if (sigalg != NULL)
                X509_ALGOR_get0(&sigobj, NULL, NULL, sigalg);
            if (sigobj != NULL)
                OBJ_obj2txt(oidbuf, sizeof(oidbuf), sigobj, 1);
            if (strcmp(oidbuf, oid ?: "") != 0) {
                printf("FAIL: %s %s signature OID %s != %s\n",
                       producer ?: "?", alg ?: "?", oidbuf, oid ?: "?");
                failures++;
            } else if (!spki_equals(X509_get_X509_PUBKEY(cert), spki, spki_len)) {
                printf("FAIL: %s %s SPKI mismatch\n", producer ?: "?", alg ?: "?");
                failures++;
            } else if (AIC_verify_x509_cert_signature(cert, cert) != 1) {
                printf("FAIL: %s %s composite cert signature\n",
                       producer ?: "?", alg ?: "?");
                failures++;
            } else {
                /* Flip the last signature byte and ensure it is rejected. */
                unsigned char *bad = malloc((size_t)cert_len);
                int rejected = 0;
                if (bad != NULL) {
                    memcpy(bad, cert_der, (size_t)cert_len);
                    bad[cert_len - 1] ^= 1;
                    p = bad;
                    X509 *bcert = d2i_X509(NULL, &p, cert_len);
                    if (bcert != NULL) {
                        rejected = AIC_verify_x509_cert_signature(bcert, bcert) != 1;
                        X509_free(bcert);
                    }
                    free(bad);
                }
                if (!rejected) {
                    printf("FAIL: %s %s tampered cert accepted\n",
                           producer ?: "?", alg ?: "?");
                    failures++;
                }
            }
        } else {
            printf("FAIL: %s %s parse cert\n", producer ?: "?", alg ?: "?");
            failures++;
        }
        if (producer != NULL && strcmp(producer, "go") == 0)
            saw_go = 1;
        if (producer != NULL && strcmp(producer, "dotnet") == 0)
            saw_dotnet = 1;
        count++;
        X509_free(cert);
        free(spki); free(sig); free(cert_der);
    }
    CHECK(count > 0 && saw_go && saw_dotnet,
          "composite vectors cover go and dotnet producers");
    printf("ok:   composite vectors checked: %d (go=%d dotnet=%d)\n",
           count, saw_go, saw_dotnet);
    cJSON_Delete(doc);
}

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : "test/cross_language";
    test_pqc(dir);
    test_composite(dir);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
