/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * openaic-tool — public AIC + CLC CLI for the patched OpenSSL build.
 *
 * Links against the patched OpenSSL 3.5 LTS build, libopenaic, cJSON, the
 * public AIC-JWT verifier and helper modules.
 *
 *   openaic-tool print       <cert.pem>
 *   openaic-tool verify      <agent.pem> --user <principal.pem> [...]
 *   openaic-tool verify-jwt  <agent.jwt> (--key <pubkey.pem> | --cert <cert.pem>) [...]
 *   openaic-tool cert-jwk    <cert.pem> [--jwks]
 *   openaic-tool spiffe      parse <id> | verify <cert.pem> <expected-id>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include "openaic.h"
#include "v3_aic.h"
#include "aic_verify.h"
#include "aick.h"
#include "aick_jwk.h"
#include "aick_spiffe.h"
#include "aick_nonce_file.h"
#include "aick_digest.h"

static X509 *load_cert(const char *path)
{
    FILE *fp = fopen(path, "rb");
    X509 *x;
    if (fp == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return NULL;
    }
    x = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
    if (x == NULL)
        fprintf(stderr, "cannot parse cert %s\n", path);
    return x;
}

/* Reads a whole text file, or stdin when path is "-".  Returns a malloc'd
 * NUL-terminated buffer (caller free()) or NULL on error. */
static char *read_all(const char *path)
{
    FILE *fp = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
    char *buf = NULL;
    size_t len = 0, cap = 0;
    int c;
    if (fp == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return NULL;
    }
    while ((c = fgetc(fp)) != EOF) {
        if (len + 2 > cap) {
            cap = cap ? cap * 2 : 4096;
            buf = realloc(buf, cap);
            if (buf == NULL)
                goto done;
        }
        buf[len++] = (char)c;
    }
    if (buf == NULL)
        buf = malloc(1);
    if (buf == NULL)
        goto done;
    buf[len] = '\0';
done:
    if (fp != stdin)
        fclose(fp);
    return buf;
}

static void print_principal_uid(const AIC_PRINCIPALUID *pu)
{
    char *s = AIC_principalUid_to_string(pu);
    printf("  principalUid: %s\n", s != NULL ? s : "(invalid)");
    free(s);
}

static void print_capabilities(const char *label, STACK_OF(AIC_CAPABILITY) *st)
{
    int i, n = st == NULL ? 0 : sk_AIC_CAPABILITY_num(st);
    for (i = 0; i < n; i++) {
        AIC_CAPABILITY *c = sk_AIC_CAPABILITY_value(st, i);
        printf("  %s: ", label);
        if (c->schemeId != NULL)
            printf("%.*s:", ASN1_STRING_length(c->schemeId),
                   ASN1_STRING_get0_data(c->schemeId));
        if (c->capabilityId != NULL)
            printf("%.*s", ASN1_STRING_length(c->capabilityId),
                   ASN1_STRING_get0_data(c->capabilityId));
        if (c->parameters != NULL) {
            char *json = openaic_params_pretty(c->parameters->data,
                                               c->parameters->length);
            if (json != NULL) {
                if (!openaic_params_is_container(c->parameters->data,
                                                  c->parameters->length))
                    printf(" params=%s [WARNING: not JSON object/array]", json);
                else
                    printf(" params=%s", json);
                free(json);
            } else {
                printf(" params=<non-json %d bytes>", c->parameters->length);
            }
        }
        printf("\n");
    }
}

static int cmd_print(int argc, char **argv)
{
    X509 *cert;
    AIC *aic;
    const AIC_DELEGATIONAUTH *da;
    int crit = 0;

    if (argc < 1) {
        fprintf(stderr, "usage: openaic-tool print <cert.pem>\n");
        return 2;
    }
    cert = load_cert(argv[0]);
    if (cert == NULL)
        return 1;

    aic = X509_get_ext_d2i(cert, NID_AIC, &crit, NULL);
    if (aic == NULL) {
        printf("certificate has no AIC extension\n");
        X509_free(cert);
        return 0;
    }
    if (AIC_validate(aic, NULL) != 1)
        printf("AIC: WARNING: fails spec validation\n");

    printf("AIC extension (critical=%d):\n", crit);
    printf("  version: %ld\n",
           aic->version != NULL ? ASN1_INTEGER_get(aic->version) : -1);
    if (aic->agentId != NULL)
        printf("  agentId: %.*s\n", ASN1_STRING_length(aic->agentId),
               ASN1_STRING_get0_data(aic->agentId));
    print_principal_uid(aic->principalUid);
    print_capabilities("capability", aic->capabilities);
    print_capabilities("authorizationConstraint", aic->authorizationConstraints);

    da = aic->delegationAuthorization;
    if (da != NULL) {
        printf("  delegationAuthorization:\n");
        if (da->reason != NULL && da->reason->reasonCode != NULL)
            printf("    reasonCode: %.*s\n",
                   ASN1_STRING_length(da->reason->reasonCode),
                   ASN1_STRING_get0_data(da->reason->reasonCode));
        if (da->requestedLifetime != NULL)
            printf("    requestedLifetime: %ld\n",
                   ASN1_INTEGER_get(da->requestedLifetime));
        if (da->timestamp != NULL)
            printf("    timestamp: %.*s\n",
                   ASN1_STRING_length(da->timestamp),
                   ASN1_STRING_get0_data(da->timestamp));
        if (da->nonce != NULL)
            printf("    nonce (%d bytes)\n", ASN1_STRING_length(da->nonce));
        if (da->signatureValue != NULL)
            printf("    signatureValue (%d bytes)\n",
                   ASN1_STRING_length(da->signatureValue));
    }
    AIC_free(aic);
    X509_free(cert);
    return 0;
}

static void print_verify_usage(void)
{
    fprintf(stderr,
        "usage: openaic-tool verify <agent.pem> [options]\n"
        "options:\n"
        "  --user <principal.pem>   principal cert whose SPKI signed the DA\n"
        "                           (repeatable; at least one needed for --verify-da)\n"
        "  --check-spki             require principalUid.keyHash == SPKI(principal) [default]\n"
        "  --no-check-spki          skip the keyHash cross-check\n"
        "  --verify-da              verify the DelegationAuthorization signature [default]\n"
        "  --no-verify-da           skip DA signature verification\n"
        "  --require                fail if the cert lacks an AIC extension\n"
        "  --no-require             tolerate missing AIC (return success, print 'absent')\n"
        "  --check-spiffe           enforce AIC -03 SPIFFE agentId mapping\n"
        "  --require-pqc            require ML-DSA/Composite policy on DA and certs\n"
        "  --replay                 anti-replay: reject reused nonces (stateful)\n");
}

static int cmd_verify(int argc, char **argv)
{
    X509 *agent = NULL, *user = NULL;
    STACK_OF(X509) *untrusted = NULL;
    AIC_VERIFY_OPTS opts;
    int rc, i, error = 0;

    if (argc < 1) {
        print_verify_usage();
        return 2;
    }
    agent = load_cert(argv[0]);
    if (agent == NULL)
        return 1;

    memset(&opts, 0, sizeof(opts));
    opts.flags = AIC_VERIFY_CHECK_SPKI | AIC_VERIFY_VERIFY_DA;
    for (i = 1; i < argc && !error; i++) {
        if (strcmp(argv[i], "--user") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "error: --user needs a cert path\n");
                error = 1;
                break;
            }
            user = load_cert(argv[++i]);
            if (user == NULL) {
                error = 1;
                break;
            }
            if (untrusted == NULL) {
                untrusted = sk_X509_new_null();
                if (untrusted == NULL)
                    error = 1;
            }
            if (!error && sk_X509_push(untrusted, user) <= 0)
                error = 1;
        } else if (strcmp(argv[i], "--check-spki") == 0) {
            opts.flags |= AIC_VERIFY_CHECK_SPKI;
        } else if (strcmp(argv[i], "--no-check-spki") == 0) {
            opts.flags &= ~AIC_VERIFY_CHECK_SPKI;
        } else if (strcmp(argv[i], "--verify-da") == 0) {
            opts.flags |= AIC_VERIFY_VERIFY_DA;
        } else if (strcmp(argv[i], "--no-verify-da") == 0) {
            opts.flags &= ~AIC_VERIFY_VERIFY_DA;
        } else if (strcmp(argv[i], "--require") == 0) {
            opts.flags |= AIC_VERIFY_REQUIRE;
        } else if (strcmp(argv[i], "--no-require") == 0) {
            opts.flags &= ~AIC_VERIFY_REQUIRE;
        } else if (strcmp(argv[i], "--check-spiffe") == 0) {
            opts.flags |= AIC_VERIFY_CHECK_SPIFFE;
        } else if (strcmp(argv[i], "--require-pqc") == 0) {
            opts.flags |= AIC_VERIFY_REQUIRE_PQC;
        } else if (strcmp(argv[i], "--replay") == 0) {
            opts.flags |= AIC_VERIFY_REPLAY;
            if (opts.replay == NULL)
                opts.replay = AIC_replay_new();
        } else {
            fprintf(stderr, "error: unknown option: %s\n", argv[i]);
            error = 1;
        }
    }
    if (error) {
        AIC_replay_free(opts.replay);
        sk_X509_pop_free(untrusted, X509_free);
        X509_free(agent);
        print_verify_usage();
        return 2;
    }

    rc = AIC_verify_cert(agent, untrusted, &opts);
    if (rc == 1)
        printf("AIC verified OK\n");
    else if (rc == 0)
        printf("AIC verification FAILED\n");
    else
        printf("certificate has no AIC extension (not required)\n");

    AIC_replay_free(opts.replay);
    sk_X509_pop_free(untrusted, X509_free);
    X509_free(agent);
    return rc == 1 ? 0 : 1;
}

static void print_verify_jwt_usage(void)
{
    fprintf(stderr,
        "usage: openaic-tool verify-jwt <token> (--key <pubkey.pem> |"
        " --cert <cert.pem>) [options]\n"
        "  token may be a file path or '-' for stdin\n"
        "options:\n"
        "  --iss <value>                  require iss claim to equal this\n"
        "  --aud <value>                  require aud claim to equal this\n"
        "  --now <unix>                   evaluate time claims against this timestamp"
        " (default: system clock)\n"
        "  --allow-unconstrained-bearer   explicitly accept tokens without a presenter PoP\n"
        "  --require-pqc                  require outer/DA JWS alg to be ML-DSA-44/65/87\n"
        "  --principal-key <pubkey.pem>   public key to verify the inner da JWT\n"
        "  --presenter-key <pubkey.pem>   presenter key for da.ver=3 agent_key_binding\n"
        "  --require-jti-nonce-match      require outer.jti == DA nonce\n"
        "  --constraint-strict            unknown aic.constraints fail closed\n"
        "  --reject-depth-gt1             reject max_depth > 1\n"
        "  --source-ip <ip>               request context for allowed-cidr\n"
        "  --concurrent <n>               request concurrency for max-concurrent\n"
        "  --status-ok | --status-deny    status checker result for step10\n"
        "  --pa <pa.json>                 PrincipalAuthorization material for step6\n"
        "  --request-capability <scheme:id>  request capability for step9\n"
        "  --request-params <json>       request capability params for step9 plugin\n"
        "  --plugin-allow | --plugin-deny    scheme plugin result for step9\n"
        "  --decision                     print derived actor/executor decision JSON\n"
        "  --issuer-jwks <jwks.json>      resolve outer issuer key by kid\n"
        "  --principal-jwks <jwks.json>   resolve DA principal key by kid\n"
        "  --replay-file <file>             persistent nonce/jti replay store\n"
        "  --plugin-registry-allow <scheme> register allow scheme plugin (repeatable)\n"
        "  --plugin-registry-deny <scheme>  register deny scheme plugin (repeatable)\n");
}

static int verify_jwt_plugin_allow(const char *scheme, const char *id,
                                   const cJSON *params,
                                   const aick_jwt_request_ctx_t *ctx,
                                   char *reason, size_t rn, void *ud)
{
    (void)scheme; (void)id; (void)params; (void)ctx;
    (void)reason; (void)rn; (void)ud;
    return 0;
}

static int verify_jwt_plugin_deny(const char *scheme, const char *id,
                                  const cJSON *params,
                                  const aick_jwt_request_ctx_t *ctx,
                                  char *reason, size_t rn, void *ud)
{
    (void)scheme; (void)id; (void)params; (void)ctx; (void)ud;
    snprintf(reason, rn, "denied by test plugin");
    return 1;
}

static int verify_jwt_scheme_allow(const char *id, const cJSON *params,
                                   const aick_jwt_request_ctx_t *ctx,
                                   char *reason, size_t rn, void *ud)
{
    (void)id; (void)params; (void)ctx; (void)reason; (void)rn; (void)ud;
    return 0;
}

static int verify_jwt_scheme_deny(const char *id, const cJSON *params,
                                  const aick_jwt_request_ctx_t *ctx,
                                  char *reason, size_t rn, void *ud)
{
    (void)id; (void)params; (void)ctx; (void)ud;
    snprintf(reason, rn, "denied by scheme registry plugin");
    return 1;
}

static int verify_jwt_status_allow(const cJSON *status, char *reason,
                                   size_t rn, void *ud)
{
    (void)status; (void)reason; (void)rn; (void)ud;
    return 0;
}

static int verify_jwt_status_deny(const cJSON *status, char *reason,
                                  size_t rn, void *ud)
{
    (void)status; (void)ud;
    snprintf(reason, rn, "denied by test status checker");
    return 1;
}

static EVP_PKEY *load_pubkey(const char *key_path, const char *cert_path)
{
    FILE *fp;
    EVP_PKEY *pk = NULL;
    if (key_path != NULL) {
        fp = fopen(key_path, "rb");
        if (fp == NULL) {
            fprintf(stderr, "cannot open key %s\n", key_path);
            return NULL;
        }
        pk = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
        fclose(fp);
        if (pk == NULL)
            fprintf(stderr, "cannot parse public key %s\n", key_path);
        return pk;
    }
    if (cert_path != NULL) {
        X509 *x = load_cert(cert_path);
        if (x == NULL)
            return NULL;
        pk = X509_get_pubkey(x);
        X509_free(x);
        if (pk == NULL)
            fprintf(stderr, "cannot extract public key from %s\n", cert_path);
        return pk;
    }
    return NULL;
}

static void print_aic_claims(cJSON *payload)
{
    cJSON *aic = cJSON_GetObjectItem(payload, "aic");
    if (aic == NULL) {
        printf("--- aic ---\n  (none)\n");
        return;
    }
    const char *const keys[] = { "capabilities", "authorizationConstraints" };
    const char *const labels[] = { "capability(s)", "authorizationConstraint(s)" };
    for (size_t idx = 0; idx < 2; idx++) {
        cJSON *arr = cJSON_GetObjectItem(aic, keys[idx]);
        size_t n = 0;
        if (arr != NULL && cJSON_IsArray(arr))
            for (cJSON *it = arr->child; it != NULL; it = it->next)
                n++;
        printf("  %s: %zu\n", labels[idx], n);
        if (arr != NULL && cJSON_IsArray(arr))
            for (cJSON *it = arr->child; it != NULL; it = it->next) {
                char *s = cJSON_PrintUnformatted(it);
                printf("    %s\n", s != NULL ? s : "(?)");
                free(s);
            }
    }
}

static int replay_da_cb(const char *nonce, char *reason, size_t rn, void *ud) {
    if (nonce == NULL || strlen(nonce) > 1000) {
        if (reason && rn) snprintf(reason, rn, "nonce store: invalid argument");
        return 1;
    }
    char key[1024];
    snprintf(key, sizeof key, "da:%s", nonce);
    return aick_nonce_file_check_add((const char *)ud, key, reason, rn);
}

static int replay_jti_cb(const char *jti, char *reason, size_t rn, void *ud) {
    if (jti == NULL || strlen(jti) > 1000) {
        if (reason && rn) snprintf(reason, rn, "nonce store: invalid argument");
        return 1;
    }
    char key[1024];
    snprintf(key, sizeof key, "jti:%s", jti);
    return aick_nonce_file_check_add((const char *)ud, key, reason, rn);
}

static int cmd_verify_jwt(int argc, char **argv)
{
    const char *token_path = NULL, *key_path = NULL, *cert_path = NULL;
    const char *iss = NULL, *aud = NULL, *pa_path = NULL, *req_cap = NULL;
    const char *req_params_text = NULL;
    const char *issuer_jwks_path = NULL, *principal_jwks_path = NULL;
    const char *replay_file = NULL;
    const char *reg_allow[64];
    const char *reg_deny[64];
    size_t nreg_allow = 0, nreg_deny = 0;
    aick_jwt_plugin_registry_t *preg = NULL;
    int64_t now = -1;
    int show_decision = 0;
    aick_bearer_opts_t bopts;
    cJSON *pa_json = NULL, *req_params_json = NULL;
    cJSON *issuer_jwks_json = NULL, *principal_jwks_json = NULL;
    char req_buf[1024];
    int i;
    memset(&bopts, 0, sizeof bopts);

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_path = argv[++i];
        } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            cert_path = argv[++i];
        } else if (strcmp(argv[i], "--iss") == 0 && i + 1 < argc) {
            iss = argv[++i];
        } else if (strcmp(argv[i], "--aud") == 0 && i + 1 < argc) {
            aud = argv[++i];
        } else if (strcmp(argv[i], "--now") == 0 && i + 1 < argc) {
            now = strtoll(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--allow-unconstrained-bearer") == 0) {
            bopts.allow_unconstrained_bearer = 1;
        } else if (strcmp(argv[i], "--require-pqc") == 0) {
            bopts.require_pqc = 1;
        } else if (strcmp(argv[i], "--principal-key") == 0 && i + 1 < argc) {
            bopts.principal_key = load_pubkey(argv[++i], NULL);
            if (bopts.principal_key == NULL)
                return 1;
        } else if (strcmp(argv[i], "--presenter-key") == 0 && i + 1 < argc) {
            bopts.presenter_key = load_pubkey(argv[++i], NULL);
            if (bopts.presenter_key == NULL) {
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
                return 1;
            }
        } else if (strcmp(argv[i], "--require-jti-nonce-match") == 0) {
            bopts.require_jti_nonce_match = 1;
        } else if (strcmp(argv[i], "--constraint-strict") == 0) {
            bopts.constraint_strict = 1;
        } else if (strcmp(argv[i], "--reject-depth-gt1") == 0) {
            bopts.reject_depth_gt1 = 1;
        } else if (strcmp(argv[i], "--source-ip") == 0 && i + 1 < argc) {
            bopts.source_ip = argv[++i];
        } else if (strcmp(argv[i], "--concurrent") == 0 && i + 1 < argc) {
            bopts.concurrent_count = (int)strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--status-ok") == 0) {
            bopts.status_checker = verify_jwt_status_allow;
        } else if (strcmp(argv[i], "--status-deny") == 0) {
            bopts.status_checker = verify_jwt_status_deny;
        } else if (strcmp(argv[i], "--pa") == 0 && i + 1 < argc) {
            pa_path = argv[++i];
        } else if (strcmp(argv[i], "--request-capability") == 0 && i + 1 < argc) {
            req_cap = argv[++i];
        } else if (strcmp(argv[i], "--request-params") == 0 && i + 1 < argc) {
            req_params_text = argv[++i];
        } else if (strcmp(argv[i], "--plugin-allow") == 0) {
            bopts.capability_plugin = verify_jwt_plugin_allow;
        } else if (strcmp(argv[i], "--plugin-deny") == 0) {
            bopts.capability_plugin = verify_jwt_plugin_deny;
        } else if (strcmp(argv[i], "--decision") == 0) {
            show_decision = 1;
        } else if (strcmp(argv[i], "--issuer-jwks") == 0 && i + 1 < argc) {
            issuer_jwks_path = argv[++i];
        } else if (strcmp(argv[i], "--principal-jwks") == 0 && i + 1 < argc) {
            principal_jwks_path = argv[++i];
        } else if (strcmp(argv[i], "--replay-file") == 0 && i + 1 < argc) {
            replay_file = argv[++i];
        } else if (strcmp(argv[i], "--plugin-registry-allow") == 0 && i + 1 < argc) {
            if (nreg_allow >= sizeof reg_allow / sizeof reg_allow[0]) {
                fprintf(stderr, "error: too many --plugin-registry-allow options\n");
                return 2;
            }
            reg_allow[nreg_allow++] = argv[++i];
        } else if (strcmp(argv[i], "--plugin-registry-deny") == 0 && i + 1 < argc) {
            if (nreg_deny >= sizeof reg_deny / sizeof reg_deny[0]) {
                fprintf(stderr, "error: too many --plugin-registry-deny options\n");
                return 2;
            }
            reg_deny[nreg_deny++] = argv[++i];
        } else if (argv[i][0] == '-' && token_path == NULL &&
                   i < argc - 1 && strcmp(argv[i], "-") != 0) {
            fprintf(stderr, "error: unknown option: %s\n", argv[i]);
            print_verify_jwt_usage();
            return 2;
        } else {
            if (token_path != NULL) {
                fprintf(stderr, "error: unexpected argument: %s\n", argv[i]);
                print_verify_jwt_usage();
                return 2;
            }
            token_path = argv[i];
        }
    }
    if (token_path == NULL || (key_path == NULL && cert_path == NULL &&
                               issuer_jwks_path == NULL)) {
        print_verify_jwt_usage();
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
        EVP_PKEY_free(bopts.presenter_key);
        return 2;
    }
    if (req_cap != NULL) {
        if (strlen(req_cap) >= sizeof req_buf) {
            fprintf(stderr, "error: request capability too long\n");
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 2;
        }
        snprintf(req_buf, sizeof req_buf, "%s", req_cap);
        char *colon = strchr(req_buf, ':');
        if (colon == NULL || colon == req_buf || colon[1] == '\0') {
            fprintf(stderr, "error: --request-capability expects scheme:id\n");
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 2;
        }
        *colon = '\0';
        bopts.request_scheme = req_buf;
        bopts.request_id = colon + 1;
    }
    if (pa_path != NULL) {
        char *ptext = read_all(pa_path);
        if (ptext == NULL) {
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 1;
        }
        pa_json = cJSON_Parse(ptext);
        free(ptext);
        if (pa_json == NULL || !cJSON_IsObject(pa_json)) {
            fprintf(stderr, "error: cannot parse PA JSON %s\n", pa_path);
            cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 1;
        }
        bopts.principal_authorization = pa_json;
    }
    if (req_params_text != NULL) {
        req_params_json = cJSON_Parse(req_params_text);
        if (req_params_json == NULL) {
            fprintf(stderr, "error: --request-params is not valid JSON\n");
            cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 2;
        }
        bopts.request_params = req_params_json;
    }
    if (issuer_jwks_path != NULL) {
        char *jtext = read_all(issuer_jwks_path);
        if (jtext == NULL) {
            cJSON_Delete(req_params_json);
            cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 1;
        }
        issuer_jwks_json = cJSON_Parse(jtext);
        free(jtext);
        if (issuer_jwks_json == NULL || !cJSON_IsObject(issuer_jwks_json)) {
            fprintf(stderr, "error: cannot parse issuer JWKS %s\n",
                    issuer_jwks_path);
            cJSON_Delete(issuer_jwks_json);
            cJSON_Delete(req_params_json);
            cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 1;
        }
        bopts.issuer_jwks = issuer_jwks_json;
    }
    if (principal_jwks_path != NULL) {
        char *jtext = read_all(principal_jwks_path);
        if (jtext == NULL) {
            cJSON_Delete(issuer_jwks_json);
            cJSON_Delete(req_params_json);
            cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 1;
        }
        principal_jwks_json = cJSON_Parse(jtext);
        free(jtext);
        if (principal_jwks_json == NULL || !cJSON_IsObject(principal_jwks_json)) {
            fprintf(stderr, "error: cannot parse principal JWKS %s\n",
                    principal_jwks_path);
            cJSON_Delete(principal_jwks_json);
            cJSON_Delete(issuer_jwks_json);
            cJSON_Delete(req_params_json);
            cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 1;
        }
        bopts.principal_jwks = principal_jwks_json;
    }

    if (nreg_allow + nreg_deny > 0) {
        char perr[128] = "";
        preg = aick_jwt_plugin_registry_new();
        int reg_ok = preg != NULL;
        for (size_t k = 0; reg_ok && k < nreg_allow; k++)
            reg_ok = aick_jwt_plugin_register(preg, reg_allow[k],
                                              verify_jwt_scheme_allow, NULL,
                                              perr, sizeof perr) == 0;
        for (size_t k = 0; reg_ok && k < nreg_deny; k++)
            reg_ok = aick_jwt_plugin_register(preg, reg_deny[k],
                                              verify_jwt_scheme_deny, NULL,
                                              perr, sizeof perr) == 0;
        if (!reg_ok) {
            fprintf(stderr, "error: plugin registry: %s\n",
                    perr[0] ? perr : "out of memory");
            cJSON_Delete(issuer_jwks_json);
            cJSON_Delete(principal_jwks_json);
            cJSON_Delete(req_params_json);
            cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 1;
        }
        bopts.capability_plugins = preg;
    }

    EVP_PKEY *pk = NULL;
    if (key_path != NULL || cert_path != NULL) {
        pk = load_pubkey(key_path, cert_path);
        if (pk == NULL) {
            cJSON_Delete(issuer_jwks_json);
            cJSON_Delete(principal_jwks_json);
            cJSON_Delete(req_params_json);
            cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
            EVP_PKEY_free(bopts.presenter_key);
            return 1;
        }
    }
    char *token = read_all(token_path);
    if (token == NULL) {
        cJSON_Delete(issuer_jwks_json);
        cJSON_Delete(principal_jwks_json);
        cJSON_Delete(req_params_json);
        cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
        EVP_PKEY_free(bopts.presenter_key);
        EVP_PKEY_free(pk);
        return 1;
    }
    size_t tl = strlen(token);
    while (tl > 0 && (token[tl - 1] == '\n' || token[tl - 1] == '\r'))
        token[--tl] = '\0';

    if (now < 0) {
        now = (int64_t)time(NULL);
    }
    if (replay_file != NULL) {
        bopts.nonce_check = replay_da_cb;
        bopts.nonce_ud = (void *)replay_file;
        bopts.jti_check = replay_jti_cb;
        bopts.jti_ud = (void *)replay_file;
        bopts.check_outer_jti = 1;
    }

    cJSON *header = NULL, *payload = NULL;
    char reason[512] = { 0 };
    int rc = aick_bearer_verify_ex(token, pk, iss, aud, now, &bopts,
                                   &header, &payload, reason, sizeof reason);
    if (rc != CLC_OK) {
        fprintf(stderr, "verify-jwt FAILED: %s\n", reason);
        cJSON_Delete(issuer_jwks_json);
        cJSON_Delete(principal_jwks_json);
        cJSON_Delete(req_params_json);
        cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
        EVP_PKEY_free(bopts.presenter_key);
        EVP_PKEY_free(pk);
        free(token);
        return 1;
    }

    const cJSON *alg = cJSON_GetObjectItem(header, "alg");
    const cJSON *kid = cJSON_GetObjectItem(header, "kid");
    printf("signature+claims OK (alg=%s, kid=%s)\n",
           alg != NULL && cJSON_IsString(alg) ? alg->valuestring : "?",
           kid != NULL && cJSON_IsString(kid) ? kid->valuestring : "?");
    {
        char *s = cJSON_Print(header);
        printf("--- outer header ---\n%s\n", s != NULL ? s : "(?)");
        free(s);
    }
    {
        char *s = cJSON_Print(payload);
        printf("--- outer payload ---\n%s\n", s != NULL ? s : "(?)");
        free(s);
    }
    print_aic_claims(payload);
    if (show_decision) {
        aick_jwt_decision_t dec;
        memset(&dec, 0, sizeof dec);
        if (aick_bearer_decision(payload, &dec, reason, sizeof reason)) {
            cJSON *d = cJSON_CreateObject();
            cJSON_AddStringToObject(d, "actor", dec.actor ? dec.actor : "");
            cJSON_AddStringToObject(d, "executor", dec.executor ? dec.executor : "");
            cJSON_AddStringToObject(d, "principal", dec.principal ? dec.principal : "");
            cJSON *ca = cJSON_AddArrayToObject(d, "capabilities");
            for (size_t k = 0; k < dec.ncapabilities; k++)
                cJSON_AddItemToArray(ca, cJSON_CreateString(dec.capabilities[k]));
            if (dec.nnotes > 0) {
                cJSON *na = cJSON_AddArrayToObject(d, "notes");
                for (size_t k = 0; k < dec.nnotes; k++)
                    cJSON_AddItemToArray(na, cJSON_CreateString(dec.notes[k]));
            }
            char *ds = cJSON_PrintUnformatted(d);
            printf("--- decision ---\n%s\n", ds != NULL ? ds : "(?)");
            free(ds);
            cJSON_Delete(d);
        } else {
            fprintf(stderr, "decision error: %s\n", reason);
        }
        aick_jwt_decision_free(&dec);
    }

    cJSON_Delete(header);
    cJSON_Delete(payload);
    cJSON_Delete(issuer_jwks_json);
    cJSON_Delete(principal_jwks_json);
    cJSON_Delete(req_params_json);
    cJSON_Delete(pa_json);
            aick_jwt_plugin_registry_free(preg);
    EVP_PKEY_free(bopts.principal_key);
    EVP_PKEY_free(bopts.presenter_key);
    EVP_PKEY_free(pk);
    free(token);
    return 0;
}

static int cmd_spiffe(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "usage: openaic-tool spiffe parse <id>\n"
                "       openaic-tool spiffe verify <cert.pem> <expected-id>\n");
        return 2;
    }
    if (strcmp(argv[0], "parse") == 0) {
        if (argc != 2) {
            fprintf(stderr, "usage: openaic-tool spiffe parse <id>\n");
            return 2;
        }
        char *td = NULL, *path = NULL, reason[128] = "";
        if (aick_spiffe_parse(argv[1], &td, &path, reason, sizeof reason) != 0) {
            fprintf(stderr, "spiffe error: %s\n", reason);
            return 1;
        }
        printf("trust_domain=%s path=%s\n", td, path);
        free(td); free(path);
        return 0;
    }
    if (strcmp(argv[0], "verify") == 0) {
        if (argc != 3) {
            fprintf(stderr, "usage: openaic-tool spiffe verify <cert.pem> <expected-id>\n");
            return 2;
        }
        X509 *cert = load_cert(argv[1]);
        if (cert == NULL) return 1;
        char *got = NULL;
        int rc = aick_spiffe_extract_cert(cert, &got);
        int ok = aick_spiffe_verify_san(cert, argv[2]);
        X509_free(cert);
        if (rc != 0) {
            printf("no SPIFFE SAN\n");
            return 1;
        }
        printf("%s\n", got);
        free(got);
        if (!ok) {
            fprintf(stderr, "spiffe verify: mismatch\n");
            return 1;
        }
        printf("spiffe OK\n");
        return 0;
    }
    fprintf(stderr, "usage: openaic-tool spiffe parse|verify ...\n");
    return 2;
}

static int cmd_cert_jwk(int argc, char **argv)
{
    if (argc < 1 || argc > 2) {
        fprintf(stderr,
                "usage: openaic-tool cert-jwk <cert.pem> [--jwks]\n");
        return 2;
    }
    int jwks = 0;
    if (argc == 2) {
        if (strcmp(argv[1], "--jwks") != 0) {
            fprintf(stderr,
                    "usage: openaic-tool cert-jwk <cert.pem> [--jwks]\n");
            return 2;
        }
        jwks = 1;
    }
    X509 *cert = load_cert(argv[0]);
    if (cert == NULL)
        return 1;
    char reason[256] = "";
    char *out = NULL;
    int rc;
    if (jwks) {
        X509 *certs[1] = { cert };
        rc = aick_cert_to_jwks_json(certs, 1, &out, reason, sizeof reason);
    } else {
        cJSON *j = NULL;
        rc = aick_cert_to_jwk(cert, &j, reason, sizeof reason);
        if (rc == 0) {
            char *s = cJSON_PrintUnformatted(j);
            cJSON_Delete(j);
            if (s == NULL) rc = -1;
            else { out = strdup(s); cJSON_free(s); if (!out) rc = -1; }
        }
    }
    X509_free(cert);
    if (rc != 0) {
        fprintf(stderr, "cert-jwk error: %s\n",
                reason[0] ? reason : "failed");
        return 1;
    }
    printf("%s\n", out);
    free(out);
    return 0;
}


int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
                "usage: openaic-tool <print|verify|verify-jwt|cert-jwk|spiffe> ...\n");
        return 2;
    }
    if (strcmp(argv[1], "print") == 0)
        return cmd_print(argc - 2, argv + 2);
    if (strcmp(argv[1], "verify") == 0)
        return cmd_verify(argc - 2, argv + 2);
    if (strcmp(argv[1], "verify-jwt") == 0)
        return cmd_verify_jwt(argc - 2, argv + 2);
    if (strcmp(argv[1], "cert-jwk") == 0)
        return cmd_cert_jwk(argc - 2, argv + 2);
    if (strcmp(argv[1], "spiffe") == 0)
        return cmd_spiffe(argc - 2, argv + 2);
    fprintf(stderr, "unknown command: %s\n", argv[1]);
    return 2;
}
