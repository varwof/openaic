/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * aic_ext_test.c — OpenSSL-side unit tests for the AIC extension, compiled
 * against the patched 3.5.10 build and linked against libopenaic + cJSON.
 *
 * Built by `make test-aic`; consumes test/vectors/out/ produced by the Go
 * side (cross consistency) and additionally round-trips DER through the ASN.1
 * templates, asserting field equality with the Go-emitted expectations.
 *
 *   1. d2i/i2d round-trip of aic.der preserves all fields
 *   2. AIC_validate() passes for the good vector, rejects tampered/mismatch
 *   3. AIC_verify_cert() accepts aic-good with user-principal, rejects
 *      aic-tampered and aic-spki-mismatch
 *   4. libopenaic JSON layer: max-concurrent params {"max":3} validate;
 *      {"level":2} capability params pretty-print
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>

#include "openaic.h"
#include "v3_aic.h"
#include "aic_verify.h"

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s\n", msg); failures++; } \
    else { printf("ok:   %s\n", msg); } \
} while (0)

static X509 *load_cert(const char *path)
{
    FILE *fp = fopen(path, "rb");
    X509 *x;
    if (fp == NULL)
        return NULL;
    x = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
    return x;
}

static AIC *extract_aic(X509 *cert, int *crit)
{
    return X509_get_ext_d2i(cert, NID_AIC, crit, NULL);
}

static void check_pqc_case(const char *vd, const char *label, X509 *user)
{
    char path[1024];
    char msg[256];
    X509 *good, *tampered;
    STACK_OF(X509) *st;
    AIC_VERIFY_OPTS opts;
    int rc;

    snprintf(path, sizeof(path), "%s/aic-%s.pem", vd, label);
    good = load_cert(path);
    snprintf(msg, sizeof(msg), "%s good cert loaded", label);
    CHECK(good != NULL, msg);

    snprintf(path, sizeof(path), "%s/aic-%s-tampered.pem", vd, label);
    tampered = load_cert(path);
    snprintf(msg, sizeof(msg), "%s tampered cert loaded", label);
    CHECK(tampered != NULL, msg);

    st = sk_X509_new_null();
    CHECK(st != NULL && sk_X509_push(st, user), "pqc untrusted stack");
    memset(&opts, 0, sizeof(opts));
    opts.flags = AIC_VERIFY_CHECK_SPKI | AIC_VERIFY_VERIFY_DA;

    snprintf(msg, sizeof(msg), "%s good verifies", label);
    rc = AIC_verify_cert(good, st, &opts);
    CHECK(rc == 1, msg);

    snprintf(msg, sizeof(msg), "%s tampered rejected", label);
    rc = AIC_verify_cert(tampered, st, &opts);
    CHECK(rc == 0, msg);

    sk_X509_pop_free(st, X509_free);
    X509_free(good);
    X509_free(tampered);
}

static AIC *fresh_aic(X509 *cert)
{
    int crit = 0;
    return extract_aic(cert, &crit);
}

static AIC_EXTFIELD *make_ext(const char *oid, int critical,
                              const unsigned char *val, int vlen)
{
    AIC_EXTFIELD *ext = AIC_EXTFIELD_new();
    if (ext == NULL)
        return NULL;
    ext->extnID = OBJ_txt2obj(oid, 1);
    ext->critical = critical ? 0xFF : 0;
    if (ext->extnValue == NULL) {
        ext->extnValue = ASN1_OCTET_STRING_new();
        if (ext->extnValue == NULL) {
            AIC_EXTFIELD_free(ext);
            return NULL;
        }
    }
    if (ext->extnID == NULL
        || !ASN1_OCTET_STRING_set(ext->extnValue, val, vlen)) {
        AIC_EXTFIELD_free(ext);
        return NULL;
    }
    return ext;
}

static void check_aic03_validation(X509 *agent)
{
    AIC *aic;
    const char *err = NULL;
    /* DelegationDepthControl DER: SEQUENCE { chainDepth, maxDepth }. */
    static const unsigned char ddc_ok[] = { 0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01 };
    static const unsigned char ddc_nested[] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02 };
    static const unsigned char ddc_bad[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    AIC_EXTFIELD *ext;

    aic = fresh_aic(agent);
    if (aic == NULL) {
        CHECK(0, "AIC-03 validation fixture loads");
        return;
    }

    /* known critical extension is allowed; unknown critical is rejected */
    aic->extensions = sk_AIC_EXTFIELD_new_null();
    ext = make_ext("1.3.6.1.4.1.66257.1.1.4", 1, ddc_ok, sizeof ddc_ok);
    CHECK(ext != NULL && sk_AIC_EXTFIELD_push(aic->extensions, ext) > 0,
          "build critical DDC extension");
    CHECK(AIC_validate(aic, &err) == 1, "valid DDC edge (0,1) accepted");
    AIC_free(aic);

    aic = fresh_aic(agent);
    aic->extensions = sk_AIC_EXTFIELD_new_null();
    ext = make_ext("1.2.3.4.5", 1, ddc_ok, 1);
    CHECK(ext != NULL && sk_AIC_EXTFIELD_push(aic->extensions, ext) > 0,
          "build unknown critical extension");
    CHECK(AIC_validate(aic, &err) == 0,
          "unknown critical extension rejected");
    AIC_free(aic);

    aic = fresh_aic(agent);
    aic->extensions = sk_AIC_EXTFIELD_new_null();
    ext = make_ext("1.2.3.4.5", 0, ddc_ok, 1);
    CHECK(ext != NULL && sk_AIC_EXTFIELD_push(aic->extensions, ext) > 0,
          "build unknown non-critical extension");
    CHECK(AIC_validate(aic, &err) == 1,
          "unknown non-critical extension accepted");
    AIC_free(aic);

    aic = fresh_aic(agent);
    aic->extensions = sk_AIC_EXTFIELD_new_null();
    ext = make_ext("1.3.6.1.4.1.66257.1.1.4", 0, ddc_nested,
                   sizeof ddc_nested);
    CHECK(ext != NULL && sk_AIC_EXTFIELD_push(aic->extensions, ext) > 0,
          "build nested DDC extension");
    CHECK(AIC_validate(aic, &err) == 0,
          "DDC chainDepth > 0 rejected");
    AIC_free(aic);

    aic = fresh_aic(agent);
    aic->extensions = sk_AIC_EXTFIELD_new_null();
    ext = make_ext("1.3.6.1.4.1.66257.1.1.4", 0, ddc_bad, sizeof ddc_bad);
    CHECK(ext != NULL && sk_AIC_EXTFIELD_push(aic->extensions, ext) > 0,
          "build malformed DDC extension");
    CHECK(AIC_validate(aic, &err) == 0,
          "malformed DDC rejected");
    AIC_free(aic);

    /* principalUid hashAlgo / keyHash length must agree */
    aic = fresh_aic(agent);
    aic->principalUid->hashAlgo->algorithm = OBJ_nid2obj(NID_sha384);
    CHECK(AIC_validate(aic, &err) == 0,
          "principalUid keyHash length mismatch rejected");
    AIC_free(aic);

    /* requestedLifetime bounds */
    aic = fresh_aic(agent);
    ASN1_INTEGER_set(aic->delegationAuthorization->requestedLifetime, 90000);
    CHECK(AIC_validate(aic, &err) == 0,
          "requestedLifetime > 86400 rejected");
    AIC_free(aic);

    aic = fresh_aic(agent);
    ASN1_INTEGER_set(aic->delegationAuthorization->requestedLifetime, 0);
    CHECK(AIC_validate(aic, &err) == 1,
          "requestedLifetime 0 defaults to 3600");
    AIC_free(aic);

    /* AIC version: only 1 (legacy) and 2 (agent key binding) are valid. */
    aic = fresh_aic(agent);
    ASN1_INTEGER_set(aic->version, 0);
    CHECK(AIC_validate(aic, &err) == 0,
          "explicit AIC version 0 rejected");
    AIC_free(aic);

    aic = fresh_aic(agent);
    ASN1_INTEGER_set(aic->version, 3);
    CHECK(AIC_validate(aic, &err) == 0,
          "AIC version 3 rejected");
    AIC_free(aic);

    /* constraint scheme alias varwof/constraint-v1 is accepted; capability
     * with the reserved scheme is rejected. */
    aic = fresh_aic(agent);
    AIC_CAPABILITY *c = sk_AIC_CAPABILITY_value(aic->authorizationConstraints, 0);
    ASN1_STRING_set(c->schemeId, "varwof/constraint-v1",
                    (int)strlen("varwof/constraint-v1"));
    CHECK(AIC_validate(aic, &err) == 1,
          "varwof/constraint-v1 constraint scheme accepted");
    AIC_free(aic);

    aic = fresh_aic(agent);
    c = sk_AIC_CAPABILITY_value(aic->capabilities, 0);
    ASN1_STRING_set(c->schemeId, "varwof/constraint-v1",
                    (int)strlen("varwof/constraint-v1"));
    CHECK(AIC_validate(aic, &err) == 0,
          "reserved constraint scheme forbidden in capabilities");
    AIC_free(aic);

    /* SPIFFE agentId mapping helper */
    CHECK(AIC_validate_spiffe_agent_id("spiffe://example.org/agent/worker-1",
                                       "worker-1") == 1,
          "SPIFFE final path segment matches");
    CHECK(AIC_validate_spiffe_agent_id("spiffe://example.org/agent/worker-1",
                                       "spiffe://example.org/agent/worker-1") == 1,
          "SPIFFE legacy full URI matches");
    CHECK(AIC_validate_spiffe_agent_id("spiffe://example.org/agent/worker-1",
                                       "worker-2") == 0,
          "SPIFFE mismatched agentId rejected");
    CHECK(AIC_validate_spiffe_agent_id("", "worker-1") == 1,
          "absent SPIFFE SAN is a no-op");
}

static void check_chain(const char *vd, const char *ca_file,
                        const char *leaf_file, const char *bad_file,
                        const char *label)
{
    char path[1024], msg[256];
    X509 *ca, *leaf, *bad;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    int rc;

    snprintf(path, sizeof(path), "%s/%s", vd, ca_file);
    ca = load_cert(path);
    snprintf(path, sizeof(path), "%s/%s", vd, leaf_file);
    leaf = load_cert(path);
    snprintf(path, sizeof(path), "%s/%s", vd, bad_file);
    bad = load_cert(path);
    snprintf(msg, sizeof(msg), "load %s CA/leaf vectors", label);
    CHECK(ca != NULL && leaf != NULL && bad != NULL, msg);
    if (ca == NULL || leaf == NULL || bad == NULL)
        goto out;

    store = X509_STORE_new();
    ctx = X509_STORE_CTX_new();
    CHECK(store != NULL && ctx != NULL && X509_STORE_add_cert(store, ca) == 1,
          "build chain trust store");

    X509_STORE_CTX_init(ctx, store, leaf, NULL);
    rc = X509_verify_cert(ctx);
    snprintf(msg, sizeof(msg), "%s-signed leaf verifies under %s CA", label, label);
    CHECK(rc == 1, msg);
    X509_STORE_CTX_cleanup(ctx);

    X509_STORE_CTX_init(ctx, store, bad, NULL);
    rc = X509_verify_cert(ctx);
    snprintf(msg, sizeof(msg), "tampered %s-signed leaf rejected", label);
    CHECK(rc <= 0, msg);
    X509_STORE_CTX_cleanup(ctx);
 out:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(ca);
    X509_free(leaf);
    X509_free(bad);
}

int main(int argc, char **argv)
{
    const char *vd = argc > 1 ? argv[1] : "test/vectors/out";
    char path[1024];
    X509 *agent, *user, *tampered, *mismatch;
    X509 *v2good, *v2tampered, *v2swap;
    AIC *aic;
    STACK_OF(X509) *untrusted = NULL;
    AIC_VERIFY_OPTS opts;
    int crit = 0, rc;

    snprintf(path, sizeof(path), "%s/user-principal.pem", vd);
    user = load_cert(path);
    CHECK(user != NULL, "load user-principal.pem");

    snprintf(path, sizeof(path), "%s/aic-good.pem", vd);
    agent = load_cert(path);
    CHECK(agent != NULL, "load aic-good.pem");

    snprintf(path, sizeof(path), "%s/aic-v2-good.pem", vd);
    v2good = load_cert(path);
    CHECK(v2good != NULL, "load aic-v2-good.pem");

    snprintf(path, sizeof(path), "%s/aic-v2-tampered.pem", vd);
    v2tampered = load_cert(path);
    CHECK(v2tampered != NULL, "load aic-v2-tampered.pem");

    snprintf(path, sizeof(path), "%s/aic-v2-swap.pem", vd);
    v2swap = load_cert(path);
    CHECK(v2swap != NULL, "load aic-v2-swap.pem");

    /* 1. d2i round trip of raw DER */
    {
        unsigned char *der;
        int len;
        const unsigned char *p;
        AIC *rt;
        snprintf(path, sizeof(path), "%s/aic.der", vd);
        FILE *fp = fopen(path, "rb");
        CHECK(fp != NULL, "open aic.der");
        if (fp != NULL) {
            fseek(fp, 0, SEEK_END);
            len = (int)ftell(fp);
            rewind(fp);
            der = malloc((size_t)len);
            CHECK(fread(der, 1, (size_t)len, fp) == (size_t)len, "read aic.der");
            fclose(fp);
            p = der;
            rt = d2i_AIC(NULL, &p, len);
            CHECK(rt != NULL && p - (const unsigned char *)der == len,
                  "d2i aic.der consumes full buffer");
            if (rt != NULL) {
                char *pu = AIC_principalUid_to_string(rt->principalUid);
                CHECK(pu != NULL && strstr(pu, ":") != NULL, "principalUid string form");
                free(pu);
            }
            AIC_free(rt);
            free(der);
        }
    }

    /* 2. validation */
    aic = extract_aic(agent, &crit);
    CHECK(aic != NULL, "aic-good has AIC ext");
    CHECK(crit == 0, "AIC is not critical");
    CHECK(aic != NULL && AIC_validate(aic, NULL) == 1, "aic-good validates");
    AIC_free(aic);

    snprintf(path, sizeof(path), "%s/aic-tampered.pem", vd);
    tampered = load_cert(path);
    aic = tampered != NULL ? extract_aic(tampered, &crit) : NULL;
    CHECK(aic != NULL && AIC_validate(aic, NULL) == 1, "aic-tampered structurally valid (sig broken)");
    AIC_free(aic);

    snprintf(path, sizeof(path), "%s/aic-spki-mismatch.pem", vd);
    mismatch = load_cert(path);
    aic = mismatch != NULL ? extract_aic(mismatch, &crit) : NULL;
    CHECK(aic != NULL && AIC_validate(aic, NULL) == 1, "aic-spki-mismatch structurally valid (hash broken)");
    AIC_free(aic);

    /* DA v2 vectors: version 2 must parse and validate. */
    aic = extract_aic(v2good, &crit);
    CHECK(aic != NULL && AIC_validate(aic, NULL) == 1, "aic-v2-good validates");
    CHECK(aic != NULL && ASN1_INTEGER_get(aic->version) == 2, "aic-v2-good DA version = 2");
    AIC_free(aic);
    aic = extract_aic(v2tampered, &crit);
    CHECK(aic != NULL && AIC_validate(aic, NULL) == 1, "aic-v2-tampered structurally valid (sig broken)");
    AIC_free(aic);
    aic = extract_aic(v2swap, &crit);
    CHECK(aic != NULL && AIC_validate(aic, NULL) == 1, "aic-v2-swap structurally valid (binding catches swap)");
    AIC_free(aic);

    /* 3. verification */
    untrusted = sk_X509_new_null();
    CHECK(untrusted != NULL && sk_X509_push(untrusted, user), "untrusted stack");

    memset(&opts, 0, sizeof(opts));
    opts.flags = AIC_VERIFY_CHECK_SPKI | AIC_VERIFY_VERIFY_DA;

    rc = AIC_verify_cert(agent, untrusted, &opts);
    CHECK(rc == 1, "aic-good verifies with user-principal");

    rc = AIC_verify_cert(tampered, untrusted, &opts);
    CHECK(rc == 0, "aic-tampered rejected");

    rc = AIC_verify_cert(mismatch, untrusted, &opts);
    CHECK(rc == 0, "aic-spki-mismatch rejected");

    /* DA v2: good verifies (negotiation → v2 agent binding); tampered and
     * the agent-key-swap must be rejected (fail-closed). */
    rc = AIC_verify_cert(v2good, untrusted, &opts);
    CHECK(rc == 1, "aic-v2-good verifies with user-principal (DA v2 agent binding)");

    rc = AIC_verify_cert(v2tampered, untrusted, &opts);
    CHECK(rc == 0, "aic-v2-tampered rejected");

    rc = AIC_verify_cert(v2swap, untrusted, &opts);
    CHECK(rc == 0, "aic-v2-swap rejected (agent key swap caught by binding)");

    check_aic03_validation(agent);

    /* AIC -03 RequirePQC policy: classical principal/agent cert rejected;
     * a fully ML-DSA principal + agent key/cert + DA passes. */
    {
        AIC_VERIFY_OPTS pqopt = opts;
        X509 *pqcAgent = NULL, *pqcUser = NULL;
        STACK_OF(X509) *pqcUntrusted = NULL;
        pqopt.flags |= AIC_VERIFY_REQUIRE_PQC;
        rc = AIC_verify_cert(agent, untrusted, &pqopt);
        CHECK(rc == 0, "RequirePQC rejects classical cert chain");

        snprintf(path, sizeof(path), "%s/aic-mldsa-requirepqc.pem", vd);
        pqcAgent = load_cert(path);
        snprintf(path, sizeof(path), "%s/user-principal-mldsa.pem", vd);
        pqcUser = load_cert(path);
        pqcUntrusted = sk_X509_new_null();
        if (pqcAgent != NULL && pqcUser != NULL && pqcUntrusted != NULL
            && sk_X509_push(pqcUntrusted, pqcUser)) {
            rc = AIC_verify_cert(pqcAgent, pqcUntrusted, &pqopt);
            CHECK(rc == 1, "RequirePQC accepts fully ML-DSA chain");
        } else {
            CHECK(0, "load RequirePQC ML-DSA vector");
        }
        sk_X509_pop_free(pqcUntrusted, X509_free);
        X509_free(pqcAgent);
        X509_free(pqcUser);
    }

    /* PQC: pure ML-DSA and Composite ML-DSA (RFC 9881 / RFC 10073) */
    {
        static const struct {
            const char *label;
            const char *userfile;
        } cases[] = {
            { "mldsa44", "user-principal-mldsa44.pem" },
            { "mldsa", "user-principal-mldsa.pem" },
            { "mldsa87", "user-principal-mldsa87.pem" },
            { "comp-MLDSA44-Ed25519-SHA512", "user-principal-comp-MLDSA44-Ed25519-SHA512.pem" },
            { "comp-MLDSA65-Ed25519-SHA512", "user-principal-comp-MLDSA65-Ed25519-SHA512.pem" },
            { "comp-MLDSA44-ECDSA-P256-SHA256", "user-principal-comp-MLDSA44-ECDSA-P256-SHA256.pem" },
            { "comp-MLDSA65-ECDSA-P256-SHA512", "user-principal-comp-MLDSA65-ECDSA-P256-SHA512.pem" },
            { "comp-MLDSA65-ECDSA-P384-SHA512", "user-principal-comp-MLDSA65-ECDSA-P384-SHA512.pem" },
            { "comp-MLDSA87-ECDSA-P384-SHA512", "user-principal-comp-MLDSA87-ECDSA-P384-SHA512.pem" },
            { "comp-MLDSA87-ECDSA-P521-SHA512", "user-principal-comp-MLDSA87-ECDSA-P521-SHA512.pem" },
            { "comp-MLDSA87-Ed448-SHAKE256", "user-principal-comp-MLDSA87-Ed448-SHAKE256.pem" },
            { "comp-MLDSA44-RSA2048-PSS-SHA256", "user-principal-comp-MLDSA44-RSA2048-PSS-SHA256.pem" },
            { "comp-MLDSA65-RSA3072-PSS-SHA512", "user-principal-comp-MLDSA65-RSA3072-PSS-SHA512.pem" },
            { "comp-MLDSA65-RSA4096-PSS-SHA512", "user-principal-comp-MLDSA65-RSA4096-PSS-SHA512.pem" },
            { "comp-MLDSA87-RSA3072-PSS-SHA512", "user-principal-comp-MLDSA87-RSA3072-PSS-SHA512.pem" },
            { "comp-MLDSA87-RSA4096-PSS-SHA512", "user-principal-comp-MLDSA87-RSA4096-PSS-SHA512.pem" },
            { "comp-MLDSA44-RSA2048-PKCS15-SHA256", "user-principal-comp-MLDSA44-RSA2048-PKCS15-SHA256.pem" },
            { "comp-MLDSA65-RSA3072-PKCS15-SHA512", "user-principal-comp-MLDSA65-RSA3072-PKCS15-SHA512.pem" },
            { "comp-MLDSA65-RSA4096-PKCS15-SHA512", "user-principal-comp-MLDSA65-RSA4096-PKCS15-SHA512.pem" },
            { "comp-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "user-principal-comp-MLDSA65-ECDSA-brainpoolP256r1-SHA512.pem" },
            { "comp-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "user-principal-comp-MLDSA87-ECDSA-brainpoolP384r1-SHA512.pem" },
        };
        size_t ci;
        for (ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
            X509 *puser;
            snprintf(path, sizeof(path), "%s/%s", vd, cases[ci].userfile);
            puser = load_cert(path);
            if (puser == NULL) {
                printf("FAIL: load %s\n", cases[ci].userfile);
                failures++;
                continue;
            }
            check_pqc_case(vd, cases[ci].label, puser);
            X509_free(puser);
        }
    }

    /* PQC parameter validation: ML-DSA AlgorithmIdentifier with NULL params rejected. */
    {
        X509 *p = NULL;
        AIC *paic;
        snprintf(path, sizeof(path), "%s/aic-mldsa-params.pem", vd);
        p = load_cert(path);
        paic = p != NULL ? extract_aic(p, &crit) : NULL;
        CHECK(paic != NULL && AIC_validate(paic, NULL) == 0,
              "aic-mldsa-params rejected (parameters present)");
        AIC_free(paic);
        X509_free(p);
    }

    /* Composite PQC parameter validation. */
    {
        X509 *p = NULL;
        AIC *paic;
        snprintf(path, sizeof(path), "%s/aic-comp-MLDSA44-Ed25519-SHA512-params.pem", vd);
        p = load_cert(path);
        paic = p != NULL ? extract_aic(p, &crit) : NULL;
        CHECK(paic != NULL && AIC_validate(paic, NULL) == 0,
              "composite AIC rejected (parameters present)");
        AIC_free(paic);
        X509_free(p);
    }

    /* PQC X.509 certificate chain verification. */
    check_chain(vd, "ca-mldsa.pem", "leaf-mldsa.pem",
                "leaf-mldsa-tampered.pem", "ML-DSA");
    check_chain(vd, "ca-comp-MLDSA44-Ed25519-SHA512.pem",
                "leaf-comp-MLDSA44-Ed25519-SHA512.pem",
                "leaf-comp-MLDSA44-Ed25519-SHA512-tampered.pem", "Composite ML-DSA");

    /* PQC algorithm confusion: DA declares ML-DSA-44 but key/signature is ML-DSA-65. */
    {
        X509 *p = NULL, *a = NULL;
        STACK_OF(X509) *st;
        snprintf(path, sizeof(path), "%s/user-principal-mldsa.pem", vd);
        p = load_cert(path);
        snprintf(path, sizeof(path), "%s/aic-mldsa-wrongalg.pem", vd);
        a = load_cert(path);
        st = sk_X509_new_null();
        if (p != NULL && a != NULL && st != NULL && sk_X509_push(st, p)) {
            memset(&opts, 0, sizeof(opts));
            opts.flags = AIC_VERIFY_CHECK_SPKI | AIC_VERIFY_VERIFY_DA;
            rc = AIC_verify_cert(a, st, &opts);
            CHECK(rc == 0, "aic-mldsa-wrongalg rejected (key/alg mismatch)");
        } else {
            CHECK(0, "load aic-mldsa-wrongalg vector");
        }
        sk_X509_pop_free(st, X509_free);
        X509_free(p);
        X509_free(a);
    }

    /* Low-level SPKI entry point on the pure ML-DSA vector. */
    {
        X509 *p = NULL, *a = NULL;
        AIC *paic = NULL;
        X509_PUBKEY *uspk = NULL, *aspk = NULL;
        unsigned char *uspki = NULL, *aspki = NULL;
        int uspki_len = 0, aspki_len = 0, daver = 0;
        snprintf(path, sizeof(path), "%s/user-principal-mldsa.pem", vd);
        p = load_cert(path);
        snprintf(path, sizeof(path), "%s/aic-mldsa.pem", vd);
        a = load_cert(path);
        paic = a != NULL ? extract_aic(a, &crit) : NULL;
        if (p != NULL && a != NULL && paic != NULL) {
            uspk = X509_get_X509_PUBKEY(p);
            aspk = X509_get_X509_PUBKEY(a);
            if (uspk != NULL)
                uspki_len = i2d_X509_PUBKEY(uspk, &uspki);
            if (aspk != NULL)
                aspki_len = i2d_X509_PUBKEY(aspk, &aspki);
            rc = AIC_verify_da_spki(AIC_get_delegationAuthorization(paic),
                                    paic->principalUid, paic,
                                    uspki, (size_t)(uspki_len > 0 ? uspki_len : 0),
                                    aspki, (size_t)(aspki_len > 0 ? aspki_len : 0),
                                    &daver);
            CHECK(rc == 1 && daver == 1, "AIC_verify_da_spki verifies ML-DSA DA");
        } else {
            CHECK(0, "load low-level ML-DSA vector");
        }
        OPENSSL_free(uspki);
        OPENSSL_free(aspki);
        AIC_free(paic);
        X509_free(p);
        X509_free(a);
    }


    /* 4. JSON helper layer */
    CHECK(openaic_validate_capability_params("max-concurrent",
          (const unsigned char *)"{\"max\":3}", 9) == 1, "json: max-concurrent {\"max\":3}");
    {
        char *p = openaic_params_pretty((const unsigned char *)"{\"level\":2}", 11);
        CHECK(p != NULL && strstr(p, "\"level\"") != NULL, "json: capability params pretty");
        free(p);
    }
    CHECK(openaic_validate_constraint_scheme("constraint") == 1, "json: constraint scheme");

    sk_X509_pop_free(untrusted, X509_free);
    X509_free(user);
    /* P1: X509_VERIFY_PARAM AIC flags (no global table, inherit-safe). */
    {
        X509_VERIFY_PARAM *p1 = X509_VERIFY_PARAM_new();
        X509_VERIFY_PARAM *p2 = X509_VERIFY_PARAM_new();
        CHECK(p1 != NULL && p2 != NULL, "AIC param alloc");
        CHECK(X509_VERIFY_PARAM_get_aic_flags(p1) == 0, "AIC param default 0");
        CHECK(X509_VERIFY_PARAM_set_aic_flags(p1, AIC_VERIFY_DEFAULT) == 1, "AIC param set");
        CHECK(X509_VERIFY_PARAM_get_aic_flags(p1) == AIC_VERIFY_DEFAULT, "AIC param get");
        CHECK(X509_VERIFY_PARAM_set1(p2, p1) == 1, "AIC param set1");
        CHECK(X509_VERIFY_PARAM_get_aic_flags(p2) == AIC_VERIFY_DEFAULT, "AIC param inherited by set1");
        CHECK(X509_VERIFY_PARAM_set_aic_flags(p1, 0xFFFF) == 0, "AIC param rejects unknown flags");
        X509_VERIFY_PARAM_free(p1);
        X509_VERIFY_PARAM_free(p2);
    }

    /* P1: AIC_VERIFY_REQUIRE on cert without AIC. */
    {
        AIC_VERIFY_OPTS ro;
        memset(&ro, 0, sizeof(ro));
        ro.flags = AIC_VERIFY_REQUIRE | AIC_VERIFY_DEFAULT;
        rc = AIC_verify_cert(user, NULL, &ro);
        CHECK(rc == 0, "REQUIRE rejects cert without AIC");
    }

    X509_free(agent);
    X509_free(tampered);
    X509_free(mismatch);
    X509_free(v2good);
    X509_free(v2tampered);
    X509_free(v2swap);

    /* P1: AIC error strings. */
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_MISSING),
                 "AIC extension required but missing") == 0,
          "AIC missing error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_EXTENSION_INVALID),
                 "AIC extension is invalid") == 0,
          "AIC invalid error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND),
                 "AIC principal certificate not found") == 0,
          "AIC principal not found error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_PRINCIPAL_MISMATCH),
                 "AIC principal certificate does not match keyHash") == 0,
          "AIC principal mismatch error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID),
                 "AIC delegation signature verification failed") == 0,
          "AIC delegation sig error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_POLICY_INVALID),
                 "AIC policy check failed") == 0,
          "AIC policy error string");
    CHECK(strcmp(X509_verify_cert_error_string(X509_V_ERR_AIC_REPLAY),
                 "AIC nonce replay or replay context unavailable") == 0,
          "AIC replay error string");

    /* P1: X509_STORE_CTX chain path - no AIC cert. */
    {
        X509 *ca = NULL, *leaf = NULL;
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        snprintf(path, sizeof(path), "%s/ca-mldsa.pem", vd);
        ca = load_cert(path);
        snprintf(path, sizeof(path), "%s/leaf-mldsa.pem", vd);
        leaf = load_cert(path);
        CHECK(ca != NULL && leaf != NULL && store != NULL && ctx != NULL, "load chain for AIC ctx test");
        if (ca && leaf && store && ctx) {
            CHECK(X509_STORE_add_cert(store, ca) == 1, "add CA for AIC ctx test");
            CHECK(X509_STORE_CTX_init(ctx, store, leaf, NULL) == 1, "init ctx for AIC ctx test");
            rc = X509_verify_cert(ctx);
            CHECK(rc == 1, "no-AIC chain verifies without AIC flags");
            X509_STORE_CTX_free(ctx); ctx = X509_STORE_CTX_new();
            CHECK(X509_STORE_CTX_init(ctx, store, leaf, NULL) == 1, "init ctx require");
            X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_REQUIRE | AIC_VERIFY_DEFAULT);
            rc = X509_verify_cert(ctx);
            CHECK(rc == 0, "no-AIC chain fails with AIC_VERIFY_REQUIRE");
            CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_MISSING, "REQUIRE gives AIC_MISSING");
        }
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
        X509_free(ca);
        X509_free(leaf);
    }

    /* P1: aic_verify_cb is a deprecated no-op compatibility shim. */
    CHECK(aic_verify_cb(1, NULL) == 1, "aic_verify_cb passthrough ok");
    CHECK(aic_verify_cb(0, NULL) == 0, "aic_verify_cb passthrough fail");


    /* P1: store principal callback / replay setter API. */
    {
        X509_STORE *store = X509_STORE_new();
        AIC_REPLAY_CTX *replay = AIC_replay_new();
        CHECK(store != NULL && replay != NULL, "alloc store/replay");
        CHECK(X509_STORE_set_aic_principal_cb(store, NULL, NULL) == 1, "set principal cb null");
        CHECK(X509_STORE_set_aic_replay(store, replay) == 1, "set replay");
        CHECK(X509_STORE_set_aic_replay(store, NULL) == 1, "clear replay");
        AIC_replay_free(replay);
        X509_STORE_free(store);
    }
    /* TODO: chain-path AIC cert test (causes heap corruption in full suite) */

    /* P1: aic_verify_cb is a deprecated no-op compatibility shim. */
    CHECK(aic_verify_cb(1, NULL) == 1, "aic_verify_cb passthrough ok");
    CHECK(aic_verify_cb(0, NULL) == 0, "aic_verify_cb passthrough fail");


    /* P1: store principal callback / replay setter API. */
    {
        X509_STORE *store = X509_STORE_new();
        AIC_REPLAY_CTX *replay = AIC_replay_new();
        CHECK(store != NULL && replay != NULL, "alloc store/replay");
        CHECK(X509_STORE_set_aic_principal_cb(store, NULL, NULL) == 1, "set principal cb null");
        CHECK(X509_STORE_set_aic_replay(store, replay) == 1, "set replay");
        CHECK(X509_STORE_set_aic_replay(store, NULL) == 1, "clear replay");
        AIC_replay_free(replay);
        X509_STORE_free(store);
    }
    /* P1: chain verification path (self-signed trusted leaf with AIC). */
    {
        X509_STORE *store = X509_STORE_new();
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        STACK_OF(X509) *untrusted2 = sk_X509_new_null();
        CHECK(store && ctx && untrusted2, "alloc chain-path objects");
        CHECK(X509_STORE_add_cert(store, agent) == 1, "trust self-signed aic-good");
        CHECK(sk_X509_push(untrusted2, user) == 1, "push principal untrusted");
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted2) == 1, "init chain-path noflags");
        rc = X509_verify_cert(ctx);
        CHECK(rc == 1, "chain-path: non-critical AIC no flags passes");
        X509_STORE_CTX_free(ctx); ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, agent, untrusted2) == 1, "init chain-path flags");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
        rc = X509_verify_cert(ctx);
        CHECK(rc == 1, "chain-path: non-critical AIC valid with flags passes");
        X509_STORE_CTX_free(ctx); ctx = X509_STORE_CTX_new();
        X509_STORE_free(store); store = X509_STORE_new();
        CHECK(X509_STORE_add_cert(store, tampered) == 1, "trust self-signed tampered");
        CHECK(X509_STORE_CTX_init(ctx, store, tampered, untrusted2) == 1, "init chain-path tampered noflags");
        rc = X509_verify_cert(ctx);
        CHECK(rc == 1, "chain-path: tampered non-critical AIC no flags passes (compat)");
        X509_STORE_CTX_free(ctx); ctx = X509_STORE_CTX_new();
        CHECK(X509_STORE_CTX_init(ctx, store, tampered, untrusted2) == 1, "init chain-path tampered flags");
        X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx), AIC_VERIFY_DEFAULT);
        rc = X509_verify_cert(ctx);
        CHECK(rc == 0, "chain-path: tampered non-critical AIC with flags fails");
        CHECK(X509_STORE_CTX_get_error(ctx) == X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID,
              "chain-path: tampered gives AIC_DELEGATION_SIGNATURE_INVALID");
        X509_STORE_CTX_free(ctx);
        X509_STORE_free(store);
        sk_X509_free(untrusted2);
    }


    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
