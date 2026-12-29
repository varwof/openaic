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
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/obj_mac.h>


#include "v3_aic.h"
#include "aic_verify.h"

static int failures = 0;

struct ext_replay_state {
    unsigned char seen[4][32];
    int n;
    unsigned int ttl_seen;
    int fail;
};

static int ext_replay_cb(const unsigned char *nonce, size_t nonce_len,
                         uint32_t ttl_seconds, void *arg)
{
    struct ext_replay_state *st = arg;
    int i;

    if (st == NULL || nonce == NULL || nonce_len != 32)
        return 0;
    st->ttl_seen = ttl_seconds;
    if (st->fail)
        return 0;
    for (i = 0; i < st->n; i++) {
        if (memcmp(st->seen[i], nonce, 32) == 0)
            return 0;
    }
    if (st->n < 4) {
        memcpy(st->seen[st->n], nonce, 32);
        st->n++;
    }
    return 1;
}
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

static X509 *g_principal = NULL;
static int g_principal_calls = 0;
static X509 *test_principal_cb(X509_STORE_CTX *ctx, const AIC_PRINCIPALUID *uid, void *arg)
{
    (void)ctx; (void)uid; (void)arg;
    g_principal_calls++;
    return g_principal;
}

static int make_self_signed_with_aic(X509 **out, int critical, const unsigned char *der, int derlen)
{
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pk = NULL; X509 *x = NULL; X509_EXTENSION *ext = NULL; ASN1_OCTET_STRING *os = NULL;
    int ok = 0;
    if (!kctx) return 0;
    if (EVP_PKEY_keygen_init(kctx) <= 0) goto end;
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0) goto end;
    if (EVP_PKEY_keygen(kctx, &pk) <= 0) goto end;
    x = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 3600);
    X509_set_pubkey(x, pk);
    { X509_NAME *n = X509_get_subject_name(x);
      X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (unsigned char*)"aic-invalid", -1, -1, 0);
      X509_set_issuer_name(x, n); }
    os = ASN1_OCTET_STRING_new();
    if (!os) goto end;
    if (!ASN1_OCTET_STRING_set(os, der, derlen)) goto end;
    ext = X509_EXTENSION_create_by_NID(NULL, NID_AIC, critical, os);
    if (!ext) goto end;
    X509_add_ext(x, ext, -1);
    if (!X509_sign(x, pk, EVP_sha256())) goto end;
    *out = x; x = NULL; ok = 1;
end:
    ASN1_OCTET_STRING_free(os); X509_EXTENSION_free(ext); X509_free(x); EVP_PKEY_free(pk); EVP_PKEY_CTX_free(kctx);
    return ok;
}



int main(int argc, char **argv) {
    const char *vd = (argc > 1) ? argv[1] : "test/vectors/out";
    char path[1024];
    X509 *agent, *user, *tampered, *ca, *leaf, *crit_good = NULL, *crit_bad = NULL;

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
    snprintf(path, sizeof(path), "%s/aic-critical-good.pem", vd);
    crit_good = load_cert(path);
    snprintf(path, sizeof(path), "%s/aic-critical-tampered.pem", vd);
    crit_bad = load_cert(path);
    CHECK(agent && user && tampered && ca && leaf && crit_good && crit_bad, "load test certs");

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

    /* missing principal */
    {
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_add_cert(store, agent) == 1, "trust aic-good for missing principal");
        CHECK(X509_STORE_CTX_init(ctx, store, agent, NULL) == 1, "init missing principal");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
        CHECK(X509_verify_cert(ctx) == 0, "missing principal fails");
        CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND,
              "missing principal gives AIC_PRINCIPAL_NOT_FOUND");
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
    }

    /* wrong principal (different identity) */
    {
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();
        sk_X509_push(untrusted, ca); /* wrong cert, different identity */
        CHECK(X509_STORE_add_cert(store, agent) == 1, "trust aic-good for wrong principal");
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init wrong principal");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
        CHECK(X509_verify_cert(ctx) == 0, "wrong principal fails");
        {
            int err = X509_STORE_CTX_get_error(ctx);
            CHECK(err == X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND,
                  "different-identity principal gives NOT_FOUND");
        }
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
        sk_X509_free(untrusted);
    }

    /* same identity, different key => mismatch */
    {
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        EVP_PKEY *pk=NULL; X509 *same_id=NULL; int ok=0;
        if (kctx && EVP_PKEY_keygen_init(kctx)>0 && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1)>0 && EVP_PKEY_keygen(kctx,&pk)>0) {
            same_id = X509_new();
            ASN1_INTEGER_set(X509_get_serialNumber(same_id), 99);
            X509_gmtime_adj(X509_get_notBefore(same_id),0); X509_gmtime_adj(X509_get_notAfter(same_id),3600);
            X509_set_pubkey(same_id,pk);
            { X509_NAME *n=X509_get_subject_name(same_id);
              X509_NAME_add_entry_by_txt(n,"CN",MBSTRING_ASC,(unsigned char*)"alice",-1,-1,0);
              X509_NAME_add_entry_by_txt(n,"O",MBSTRING_ASC,(unsigned char*)"acme",-1,-1,0);
              X509_set_issuer_name(same_id,n); }
            ok = X509_sign(same_id,pk,EVP_sha256()) > 0;
        }
        CHECK(ok && same_id!=NULL, "make same-identity different-key cert");
        if (ok && same_id) {
            X509_STORE *store=X509_STORE_new(); X509_STORE_CTX *ctx=X509_STORE_CTX_new();
            STACK_OF(X509) *untrusted=sk_X509_new_null(); sk_X509_push(untrusted,same_id);
            X509_STORE_add_cert(store,agent);
            X509_STORE_CTX_init(ctx,store,agent,untrusted);
            X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
            CHECK(X509_verify_cert(ctx)==0, "same-identity different-key fails");
            CHECK(X509_STORE_CTX_get_error(ctx)==X509_V_ERR_AIC_PRINCIPAL_MISMATCH,
                  "same-identity different-key gives MISMATCH");
            X509_STORE_CTX_free(ctx); X509_STORE_free(store); sk_X509_free(untrusted);
        }
        X509_free(same_id); EVP_PKEY_free(pk); EVP_PKEY_CTX_free(kctx);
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

    /* critical AIC */
    {
        X509_STORE *store=X509_STORE_new(); X509_STORE_CTX *ctx=X509_STORE_CTX_new();
        STACK_OF(X509) *untrusted=sk_X509_new_null(); sk_X509_push(untrusted,user);
        CHECK(X509_STORE_add_cert(store,crit_good)==1, "trust critical good");
        CHECK(X509_STORE_CTX_init(ctx,store,crit_good,untrusted)==1, "init critical good");
        /* no explicit flags: critical must still be verified */
        CHECK(X509_verify_cert(ctx)==1, "critical valid AIC passes without explicit flags");
        X509_STORE_CTX_free(ctx); X509_STORE_free(store);
        store=X509_STORE_new(); ctx=X509_STORE_CTX_new();
        CHECK(X509_STORE_add_cert(store,crit_bad)==1, "trust critical tampered");
        CHECK(X509_STORE_CTX_init(ctx,store,crit_bad,untrusted)==1, "init critical tampered");
        CHECK(X509_verify_cert(ctx)==0, "critical tampered AIC fails");
        CHECK(X509_STORE_CTX_get_error(ctx)==X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID, "critical tampered gives DA signature invalid");
        X509_STORE_CTX_free(ctx); X509_STORE_free(store); sk_X509_free(untrusted);
    }

    /* principal callback path */
    {
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        STACK_OF(X509) *empty = sk_X509_new_null();
        g_principal = user;
        g_principal_calls = 0;
        CHECK(X509_STORE_add_cert(store, agent) == 1, "trust aic-good for cb test");
        CHECK(X509_STORE_set_aic_principal_cb(store, test_principal_cb, NULL) == 1, "set principal cb");
        CHECK(X509_STORE_CTX_init(ctx, store, agent, empty) == 1, "init cb test");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
        CHECK(X509_verify_cert(ctx) == 1, "chain verify uses principal callback");
        CHECK(g_principal_calls > 0, "principal callback invoked");
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
        sk_X509_free(empty);
        g_principal = NULL;
    }

    /* replay via store */
    {
        X509_STORE *store = X509_STORE_new();
        AIC_REPLAY_CTX *replay = AIC_replay_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();
        sk_X509_push(untrusted, user);
        CHECK(X509_STORE_add_cert(store, agent) == 1, "trust aic-good for replay");
        CHECK(X509_STORE_set_aic_replay(store, replay) == 1, "set replay on store");
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init replay #1");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT | AIC_VERIFY_REPLAY);
        CHECK(X509_verify_cert(ctx) == 1, "first verify passes with replay cache");
        X509_STORE_CTX_free(ctx);
        ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init replay #2");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT | AIC_VERIFY_REPLAY);
        CHECK(X509_verify_cert(ctx) == 0, "second verify fails on replay");
        CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_REPLAY, "replay gives AIC_REPLAY");
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
        AIC_replay_free(replay);
        sk_X509_free(untrusted);
    }

    /* replay via external store callback (persistent/dedup hook) */
    {
        struct ext_replay_state st;
        X509_STORE *store = X509_STORE_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();
        AIC_REPLAY_CTX *r1 = AIC_replay_new();
        AIC_REPLAY_CTX *r2 = AIC_replay_new();
        X509_STORE_CTX *ctx;
        memset(&st, 0, sizeof(st));
        sk_X509_push(untrusted, user);
        CHECK(X509_STORE_add_cert(store, agent) == 1, "trust aic-good for ext replay");
        AIC_replay_set_ttl(r1, 300);
        CHECK(AIC_replay_set_store(r1, ext_replay_cb, &st) == 1, "set external replay store");
        CHECK(X509_STORE_set_aic_replay(store, r1) == 1, "set replay ctx on store");
        ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init ext replay #1");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT | AIC_VERIFY_REPLAY);
        CHECK(X509_verify_cert(ctx) == 1, "ext replay first verify passes");
        X509_STORE_CTX_free(ctx);
        ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init ext replay #2");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT | AIC_VERIFY_REPLAY);
        CHECK(X509_verify_cert(ctx) == 0, "ext replay second verify fails");
        CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_REPLAY, "ext replay gives AIC_REPLAY");
        X509_STORE_CTX_free(ctx);
        CHECK(st.n == 1 && st.ttl_seen == 300, "external store saw nonce and ttl");

        /* a fresh context sharing the same external store still rejects */
        AIC_replay_set_ttl(r2, 300);
        CHECK(AIC_replay_set_store(r2, ext_replay_cb, &st) == 1, "set shared store on fresh ctx");
        CHECK(X509_STORE_set_aic_replay(store, r2) == 1, "switch store to fresh ctx");
        ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init ext replay shared");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT | AIC_VERIFY_REPLAY);
        CHECK(X509_verify_cert(ctx) == 0 && X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_REPLAY,
              "shared external store rejects across replay contexts");
        X509_STORE_CTX_free(ctx);

        /* store failure is fail-closed */
        st.fail = 1;
        CHECK(X509_STORE_set_aic_replay(store, r1) == 1, "restore first replay ctx");
        ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted) == 1, "init ext replay fail-closed");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT | AIC_VERIFY_REPLAY);
        CHECK(X509_verify_cert(ctx) == 0 && X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_REPLAY,
              "external store failure is fail-closed");
        X509_STORE_CTX_free(ctx);

        CHECK(AIC_replay_set_store(r1, NULL, NULL) == 1, "clear external replay store");
        CHECK(AIC_replay_set_store(NULL, NULL, NULL) == 0, "set store rejects NULL ctx");
        AIC_replay_free(r1);
        AIC_replay_free(r2);
        X509_STORE_free(store);
        sk_X509_free(untrusted);
    }

    /* IGNORE_CRITICAL must not bypass AIC verification failure */
    {
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();
        sk_X509_push(untrusted, user);
        CHECK(X509_STORE_add_cert(store, tampered) == 1, "trust tampered for ignore-critical");
        CHECK(X509_STORE_CTX_init(ctx, store, tampered, untrusted) == 1, "init ignore-critical");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
        X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx), X509_V_FLAG_IGNORE_CRITICAL);
        CHECK(X509_verify_cert(ctx) == 0, "IGNORE_CRITICAL does not bypass AIC failure");
        CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID,
              "IGNORE_CRITICAL still reports AIC error");
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
        sk_X509_free(untrusted);
    }

    /* invalid AIC DER in extension */
    {
        static const unsigned char bad[] = {0x30, 0x03, 0x02, 0x01, 0x2A};
        X509 *badnc=NULL, *badc=NULL;
        CHECK(make_self_signed_with_aic(&badnc, 0, bad, sizeof(bad)) == 1, "make non-critical invalid AIC cert");
        CHECK(make_self_signed_with_aic(&badc, 1, bad, sizeof(bad)) == 1, "make critical invalid AIC cert");
        if (badnc) {
            X509_STORE *store=X509_STORE_new(); X509_STORE_CTX *ctx=X509_STORE_CTX_new();
            X509_STORE_add_cert(store,badnc);
            X509_STORE_CTX_init(ctx,store,badnc,NULL);
            X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
            CHECK(X509_verify_cert(ctx)==0, "non-critical invalid AIC fails with flags");
            CHECK(X509_STORE_CTX_get_error(ctx)==X509_V_ERR_AIC_EXTENSION_INVALID, "non-critical invalid AIC error code");
            X509_STORE_CTX_free(ctx); X509_STORE_free(store);
        }
        if (badc) {
            X509_STORE *store=X509_STORE_new(); X509_STORE_CTX *ctx=X509_STORE_CTX_new();
            X509_STORE_add_cert(store,badc);
            X509_STORE_CTX_init(ctx,store,badc,NULL);
            /* no flags: critical should still force verification and fail */
            CHECK(X509_verify_cert(ctx)==0, "critical invalid AIC fails without flags");
            CHECK(X509_STORE_CTX_get_error(ctx)==X509_V_ERR_AIC_EXTENSION_INVALID, "critical invalid AIC error code");
            X509_STORE_CTX_free(ctx); X509_STORE_free(store);
        }
        X509_free(badnc); X509_free(badc);
    }

    /* duplicate AIC extension */
    {
        static const unsigned char bad[] = {0x30, 0x03, 0x02, 0x01, 0x2A};
        X509 *x=NULL; EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA,NULL);
        EVP_PKEY *pk=NULL; ASN1_OCTET_STRING *os=ASN1_OCTET_STRING_new();
        X509_EXTENSION *ext=NULL;
        if (kctx && EVP_PKEY_keygen_init(kctx)>0 && EVP_PKEY_CTX_set_rsa_keygen_bits(kctx,2048)>0 && EVP_PKEY_keygen(kctx,&pk)>0) {
            x=X509_new(); ASN1_INTEGER_set(X509_get_serialNumber(x),2);
            X509_gmtime_adj(X509_get_notBefore(x),0); X509_gmtime_adj(X509_get_notAfter(x),3600);
            X509_set_pubkey(x,pk);
            { X509_NAME *n=X509_get_subject_name(x); X509_NAME_add_entry_by_txt(n,"CN",MBSTRING_ASC,(unsigned char*)"dup",-1,-1,0); X509_set_issuer_name(x,n); }
            ASN1_OCTET_STRING_set(os,bad,sizeof(bad));
            ext=X509_EXTENSION_create_by_NID(NULL,NID_AIC,0,os);
            X509_add_ext(x,ext,-1);
            X509_add_ext(x,ext,-1);
            X509_sign(x,pk,EVP_sha256());
        }
        if (x) {
            X509_STORE *store=X509_STORE_new(); X509_STORE_CTX *ctx=X509_STORE_CTX_new();
            X509_STORE_add_cert(store,x); X509_STORE_CTX_init(ctx,store,x,NULL);
            X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
            CHECK(X509_verify_cert(ctx)==0, "duplicate AIC extension fails");
            CHECK(X509_STORE_CTX_get_error(ctx)==X509_V_ERR_AIC_EXTENSION_INVALID, "duplicate AIC gives invalid error");
            X509_STORE_CTX_free(ctx); X509_STORE_free(store);
        }
        X509_EXTENSION_free(ext); ASN1_OCTET_STRING_free(os); EVP_PKEY_free(pk); EVP_PKEY_CTX_free(kctx); X509_free(x);
    }

    /* store setter API */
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

    CHECK(AIC_openaic_version() != NULL, "AIC_openaic_version not null");
    CHECK(strstr(AIC_openaic_version(), "3.5.10") != NULL, "AIC_openaic_version contains baseline");

    X509_free(agent); X509_free(user); X509_free(tampered); X509_free(ca); X509_free(leaf); X509_free(crit_good); X509_free(crit_bad);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
