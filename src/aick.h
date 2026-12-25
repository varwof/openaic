/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * aick.h — AIC-JWT bearer verification and plugin registry (public SDK).
 *
 * The capability/decision kernel declarations live in the enterprise
 * companion aick_decision.h.
 */

#ifndef OPENAI_SRC_AICK_H
#define OPENAI_SRC_AICK_H

#include <stddef.h>

#include <cJSON.h>

#include "clc.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(AICK_HAVE_OPENSSL)
#include <openssl/evp.h>

/* Splits a JWS compact serialization into its three base64url segments.
 * *sig is malloc'd.  Use aick_jws_clear(). */
typedef struct {
    char         *hdr_b64;
    char         *pay_b64;
    unsigned char *sig;
    size_t        siglen;
    int           has_sig; /* signature segment present and non-empty */
} aick_jws_t;

int  aick_jws_split(const char *token, aick_jws_t *j);
void aick_jws_clear(aick_jws_t *j);

/* Decode a base64url (raw, no padding) segment.  *out malloc'd. */
int aick_b64u_decode(const char *s, size_t n, unsigned char **out, size_t *olen);

/* Verifies the signing input (protected header ‖ '.' ‖ payload) under the
 * given alg against pubkey.  Allowlist: ES256/384/512, RS256/384/512,
 * PS256/384/512, EdDSA (matching Go AllowedAlgs).  Implemented: ES256/RS256/
 * PS256/PS384/PS512/EdDSA; the others are recognized but not implemented
 * (matching Go ImplementedAlgs).  Returns 1 on valid signature, 0 on failure
 * with reason set (only written on failure). */
int aick_jws_verify(const aick_jws_t *j, const char *alg, EVP_PKEY *pubkey,
                    char *reason, size_t rn);

/* Optional bearer verification policy (AIC -03 alignment). */
typedef int (*aick_jwt_status_check_fn)(const cJSON *status, char *reason,
                                      size_t rn, void *ud);
typedef int (*aick_jwt_nonce_check_fn)(const char *nonce, char *reason,
                                      size_t rn, void *ud);

typedef struct {
    int64_t now;             /* evaluation time (unix sec) */
    const char *source_ip;   /* request source IP (may be NULL) */
    int concurrent_count;    /* request concurrency */
} aick_jwt_request_ctx_t;

/* Go aicjwt.CapabilityPlugin registry (map scheme -> plugin). */
typedef int (*aick_jwt_scheme_plugin_fn)(const char *id, const cJSON *params,
                                         const aick_jwt_request_ctx_t *ctx,
                                         char *reason, size_t rn, void *ud);
typedef struct aick_jwt_plugin_registry aick_jwt_plugin_registry_t;
aick_jwt_plugin_registry_t *aick_jwt_plugin_registry_new(void);
void aick_jwt_plugin_registry_free(aick_jwt_plugin_registry_t *r);
int aick_jwt_plugin_register(aick_jwt_plugin_registry_t *r, const char *scheme,
                             aick_jwt_scheme_plugin_fn fn, void *ud,
                             char *err, size_t ern);
int aick_jwt_plugin_find(const aick_jwt_plugin_registry_t *r,
                         const char *scheme);
size_t aick_jwt_plugin_count(const aick_jwt_plugin_registry_t *r);

typedef struct aick_bearer_opts_st {
    int require_pqc;               /* outer and DA JWS alg must be ML-DSA-44/65/87 */
    int allow_unconstrained_bearer; /* explicitly opt into missing presenter PoP */
    EVP_PKEY *principal_key;       /* verifies inner da JWT signature (optional) */
    EVP_PKEY *presenter_key;       /* verifies da.ver=3 agent_key_binding (optional) */
    int require_jti_nonce_match;   /* outer.jti must equal DA nonce */
    int constraint_strict;         /* unknown constraint type fails closed */
    int reject_depth_gt1;          /* reject max_depth > 1 */
    const char *source_ip;         /* request context for allowed-cidr */
    int concurrent_count;          /* request context for max-concurrent */
    aick_jwt_status_check_fn status_checker; /* step10 token status check */
    void *status_ud;
    const cJSON *principal_authorization; /* step6 PA material (borrowed) */
    const char *request_scheme;    /* step9 requested capability scheme */
    const char *request_id;        /* step9 requested capability id */
    const cJSON *request_params;   /* step9 requested capability params */
    int (*capability_plugin)(const char *scheme, const char *id,
                             const cJSON *params,
                             const aick_jwt_request_ctx_t *ctx,
                             char *reason, size_t rn, void *ud);
    void *capability_plugin_ud;
    aick_jwt_nonce_check_fn nonce_check; /* DA nonce replay hook */
    void *nonce_ud;
    aick_jwt_nonce_check_fn jti_check;   /* optional outer jti replay hook */
    void *jti_ud;
    int check_outer_jti;           /* also call jti_check/nonce_check(outer.jti) */
    const cJSON *issuer_jwks;      /* resolve outer kid when pubkey == NULL */
    const cJSON *principal_jwks;   /* resolve DA kid when principal_key == NULL */
    const aick_jwt_plugin_registry_t *capability_plugins; /* scheme -> plugin */
    const struct aick_principal_material *principal_material; /* binding lookup */
} aick_bearer_opts_t;

/* Bearer AIC-JWT verification with explicit policy options.  opts == NULL
 * preserves the legacy bare verification mode (equivalent to
 * allow_unconstrained_bearer = 1, require_pqc = 0).  On success
 * *header_out and *payload_out are malloc'd cJSON objects (caller
 * cJSON_Delete).  Returns CLC_OK or an error code with reason set. */
int aick_bearer_verify_ex(const char *token, EVP_PKEY *pubkey,
                          const char *expect_iss, const char *expect_aud,
                          int64_t now, const aick_bearer_opts_t *opts,
                          cJSON **header_out, cJSON **payload_out,
                          char *reason, size_t rn);

/* Decision derived from a verified outer AIC-JWT payload (aicjwt Decision):
 * actor/executor/principal are malloc'd strings; capabilities are full
 * "scheme:id" identifiers; notes carries non-strict ignored-constraint audit
 * notes.  Free with aick_jwt_decision_free. */
typedef struct {
    char *actor;
    char *executor;
    char *principal;
    char **capabilities;
    size_t ncapabilities;
    char **notes;
    size_t nnotes;
} aick_jwt_decision_t;

void aick_jwt_decision_free(aick_jwt_decision_t *d);
int aick_bearer_decision(const cJSON *payload, aick_jwt_decision_t *out,
                         char *reason, size_t rn);

/* Legacy convenience entry (bare verification; no PoP/PQC policy). */
int aick_bearer_verify(const char *token, EVP_PKEY *pubkey,
                       const char *expect_iss, const char *expect_aud,
                       int64_t now, cJSON **header_out, cJSON **payload_out,
                       char *reason, size_t rn);
#endif /* AICK_HAVE_OPENSSL */

#ifdef __cplusplus
}
#endif

#endif /* OPENAI_SRC_AICK_H */
