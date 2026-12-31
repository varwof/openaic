/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * Regression test for PKCS7_signatureVerify with no-prehash signers (ML-DSA):
 * an RFC 3161 TimeStampResponse signed by an ML-DSA-65 TSA must verify through
 * the PKCS7/TS path, and a tampered token must fail. The fixture is built by
 * the Go core TSA (pqcms) because OpenSSL cannot yet *sign* PKCS7 with ML-DSA.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/ts.h>

static int failures = 0;
#define CHECK(c, m) do { \
    if (c) { printf("ok:   %s\n", m); } \
    else { printf("FAIL: %s\n", m); failures++; ERR_print_errors_fp(stdout); } \
} while (0)

static X509 *load_cert(const char *path)
{
    FILE *f = fopen(path, "rb");
    X509 *x = f != NULL ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
    if (f != NULL)
        fclose(f);
    return x;
}

static BIO *data_bio(const char *path)
{
    return BIO_new_file(path, "rb");
}

static TS_VERIFY_CTX *make_ctx(const char *data_path, const char *ca_path)
{
    TS_VERIFY_CTX *ctx = TS_VERIFY_CTX_new();
    X509_STORE *store = X509_STORE_new();
    X509 *ca = load_cert(ca_path);
    BIO *data = data_bio(data_path);

    if (ctx == NULL || store == NULL || ca == NULL || data == NULL)
        goto err;
    if (!X509_STORE_add_cert(store, ca))
        goto err;
    TS_VERIFY_CTX_set_flags(ctx,
        TS_VFY_SIGNATURE | TS_VFY_VERSION | TS_VFY_SIGNER | TS_VFY_DATA);
    if (!TS_VERIFY_CTX_set0_data(ctx, data))
        goto err;
    data = NULL;
    if (!TS_VERIFY_CTX_set0_store(ctx, store))
        goto err;
    store = NULL;
    X509_free(ca);
    return ctx;
err:
    BIO_free_all(data);
    X509_STORE_free(store);
    X509_free(ca);
    TS_VERIFY_CTX_free(ctx);
    return NULL;
}

static TS_RESP *load_resp(const char *path)
{
    BIO *in = BIO_new_file(path, "rb");
    TS_RESP *r = in != NULL ? d2i_TS_RESP_bio(in, NULL) : NULL;
    BIO_free(in);
    return r;
}

int main(int argc, char **argv)
{
    const char *base = argc > 1 ? argv[1] : "test/vectors/out";
    char resp_path[1024], tampered_path[1024], ca_path[1024], data_path[1024];
    TS_RESP *resp, *tampered;
    TS_VERIFY_CTX *ctx;

    snprintf(resp_path, sizeof(resp_path), "%s/pqc-ts/tsa-resp.tsr", base);
    snprintf(tampered_path, sizeof(tampered_path),
             "%s/pqc-ts/tsa-resp-tampered.tsr", base);
    snprintf(ca_path, sizeof(ca_path), "%s/pqc-ts/ca.pem", base);
    snprintf(data_path, sizeof(data_path), "%s/pqc-ts/data.txt", base);

    resp = load_resp(resp_path);
    tampered = load_resp(tampered_path);
    CHECK(resp != NULL, "load ML-DSA TimeStampResponse fixture");
    CHECK(tampered != NULL, "load tampered ML-DSA TimeStampResponse fixture");
    if (resp == NULL || tampered == NULL)
        goto cleanup;

    /* Full RFC 3161 response verification (signature + imprint + cert chain). */
    ctx = make_ctx(data_path, ca_path);
    CHECK(ctx != NULL, "build TS verify context");
    if (ctx != NULL) {
        CHECK(TS_RESP_verify_response(ctx, resp) == 1,
              "ML-DSA-65 TimeStampResponse verifies via PKCS7/TS");
        ERR_clear_error();
        TS_VERIFY_CTX_free(ctx);
    }

    /* Detached TimeStampToken verification (openssl ts -reply -token_out). */
    ctx = make_ctx(data_path, ca_path);
    if (ctx != NULL) {
        PKCS7 *token = TS_RESP_get_token(resp);
        CHECK(token != NULL, "extract ML-DSA TimeStampToken");
        CHECK(token != NULL && TS_RESP_verify_token(ctx, token) == 1,
              "ML-DSA-65 TimeStampToken verifies via PKCS7_signatureVerify");
        ERR_clear_error();
        TS_VERIFY_CTX_free(ctx);
    }

    /* Tampered signature must be rejected. */
    ctx = make_ctx(data_path, ca_path);
    if (ctx != NULL) {
        CHECK(TS_RESP_verify_response(ctx, tampered) <= 0,
              "tampered ML-DSA TimeStampResponse rejected");
        ERR_clear_error();
        TS_VERIFY_CTX_free(ctx);
    }

cleanup:
    TS_RESP_free(resp);
    TS_RESP_free(tampered);
    if (failures != 0) {
        printf("%d test(s) failed\n", failures);
        return 1;
    }
    printf("all PKCS7/TS ML-DSA tests passed\n");
    return 0;
}
