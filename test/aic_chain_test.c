/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include "v3_aic.h"
#include "aic_verify.h"

static int failures = 0;
#define CHECK(cond, msg) do { if (cond) { printf("ok:   %s\n", msg); } \
  else { printf("FAIL: %s\n", msg); failures++; } } while (0)

static X509 *load_cert(const char *path) {
    FILE *fp = fopen(path, "rb");
    X509 *x = NULL;
    if (!fp) return NULL;
    x = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
    return x;
}

int main(int argc, char **argv) {
    const char *vd = (argc > 1) ? argv[1] : "test/vectors/out";
    char path[1024];
    X509 *agent, *user, *tampered, *ca, *leaf;

    snprintf(path, sizeof(path), "%s/aic-good.pem", vd);
    agent = load_cert(path);
    snprintf(path, sizeof(path), "%s/user-principal.pem", vd);
    user = load_cert(path);
    snprintf(path, sizeof(path), "%s/aic-tampered.pem", vd);
    tampered = load_cert(path);
    snprintf(path, sizeof(path), "%s/ca-mldsa.pem", vd);
    ca = load_cert(path);
    snprintf(path, sizeof(path), "%s/leaf-mldsa.pem", vd);
    leaf = load_cert(path);
    CHECK(agent && user && tampered && ca && leaf, "load test certs");

    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_MISSING),
                 "AIC extension required but missing") == 0, "AIC missing error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_EXTENSION_INVALID),
                 "AIC extension is invalid") == 0, "AIC invalid error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND),
                 "AIC principal certificate not found") == 0, "AIC principal not found error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_PRINCIPAL_MISMATCH),
                 "AIC principal certificate does not match keyHash") == 0, "AIC principal mismatch error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID),
                 "AIC delegation signature verification failed") == 0, "AIC delegation sig error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_POLICY_INVALID),
                 "AIC policy check failed") == 0, "AIC policy error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_REPLAY),
                 "AIC nonce replay or replay context unavailable") == 0, "AIC replay error string");

    /* no-AIC chain + REQUIRE => missing */
    {
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_add_cert(store, ca) == 1, "add CA");
        CHECK(X509_STORE_CTX_init(ctx, store, leaf, NULL) == 1, "init no-AIC ctx");
        CHECK(X509_verify_cert(ctx) == 1, "no-AIC chain verifies without AIC flags");
        X509_STORE_CTX_free(ctx);
        ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, leaf, NULL) == 1, "init no-AIC require ctx");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_REQUIRE | AIC_VERIFY_DEFAULT);
        CHECK(X509_verify_cert(ctx) == 0, "no-AIC chain fails with AIC_VERIFY_REQUIRE");
        CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_MISSING, "REQUIRE gives AIC_MISSING");
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
    }

    /* non-critical AIC self-signed leaf: flags control verification */
    {
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();
        sk_X509_push(untrusted, user);
        CHECK(X509_STORE_add_cert(store, agent) == 1, "trust self-signed aic-good");
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init aic-good noflags");
        CHECK(X509_verify_cert(ctx) == 1, "non-critical AIC no flags passes");
        X509_STORE_CTX_free(ctx);
        ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init aic-good flags");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
        CHECK(X509_verify_cert(ctx) == 1, "non-critical AIC valid with flags passes");
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
        sk_X509_free(untrusted);
    }

    /* tampered non-critical AIC */
    {
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();
        sk_X509_push(untrusted, user);
        CHECK(X509_STORE_add_cert(store, tampered) == 1, "trust self-signed tampered");
        CHECK(X509_STORE_CTX_init(ctx, store, tampered, untrusted) == 1, "init tampered noflags");
        CHECK(X509_verify_cert(ctx) == 1, "tampered non-critical AIC no flags passes (compat)");
        X509_STORE_CTX_free(ctx);
        ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, tampered, untrusted) == 1, "init tampered flags");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
        CHECK(X509_verify_cert(ctx) == 0, "tampered non-critical AIC with flags fails");
        CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID,
              "tampered gives AIC_DELEGATION_SIGNATURE_INVALID");
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
        sk_X509_free(untrusted);
    }

    {
        X509_STORE *store = X509_STORE_new();
        AIC_REPLAY_CTX *replay = AIC_replay_new();
        CHECK(X509_STORE_set_aic_principal_cb(store, NULL, NULL) == 1, "set principal cb null");
        CHECK(X509_STORE_set_aic_replay(store, replay) == 1, "set replay");
        CHECK(X509_STORE_set_aic_replay(store, NULL) == 1, "clear replay");
        AIC_replay_free(replay);
        X509_STORE_free(store);
    }

    CHECK(aic_verify_cb(1, NULL) == 1, "aic_verify_cb passthrough ok");
    CHECK(aic_verify_cb(0, NULL) == 0, "aic_verify_cb passthrough fail");

    X509_free(agent); X509_free(user); X509_free(tampered); X509_free(ca); X509_free(leaf);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
