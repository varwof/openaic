/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * aic_verify.h — AIC semantic verification hooks (openaic patch, libcrypto).
 *
 * Verification of the DelegationAuthorization evidence carried in an AIC
 * extension, mirroring github.com/varwof/core internal/ca VerifyDelegation
 * Authorization:
 *
 *   1. Reconstruct DelegationAuthTBS with the exact field order used by the
 *      client signer and gateway-lib. DA version 2 (types v0.6.0) appends a
 *      [1] EXPLICIT AgentKeyBinding over the agent's SPKI (keyHash =
 *      SHA-256(SPKI)), binding the delegation to the agent key being
 *      certified.
 *   2. Cross-validate: principalUid.keyHash must equal SHA-256(SPKI) of the
 *      user (principal) certificate found among the supplied certs.
 *   3. Verify the DA signature with the user certificate's public key,
 *      dispatching on the declared signatureAlgorithm OID (ECDSA / RSA-PKCS1
 *      / RSA-PSS / Ed25519 / ML-DSA-44/65/87 / Composite ML-DSA).
 *
 * DA version negotiation (mirrors core):
 *   - AIC version 0 (unspecified): try v2 first (when an agent SPKI is
 *     supplied), then fall back to v1. Transparently accepts legacy DAs.
 *   - AIC version 1: v1 only (legacy DER, no AgentKeyBinding).
 *   - AIC version 2: v2 only — requires a non-empty agent SPKI, fail-closed.
 *   - any other version: rejected (fail-closed).
 *
 * The AIC hooks are OFF by default — stock AIC extension behaviour is
 * unchanged. Enable explicitly with AIC_verify_cert() or the default
 * X509_STORE_CTX callback aic_verify_cb(). Separately, the patch adds
 * Composite ML-DSA signature support to X.509 chain verification via
 * AIC_verify_x509_cert_signature() (see x509_vfy.c / v3_purp.c).
 */

#ifndef OSSL_CRYPTO_X509V3_V3_AIC_VERIFY_H
# define OSSL_CRYPTO_X509V3_V3_AIC_VERIFY_H

# include <openssl/x509.h>
# include <openssl/x509_vfy.h>
# include "v3_aic.h"

# ifdef __cplusplus
extern "C" {
# endif

typedef struct aic_replay_ctx_st AIC_REPLAY_CTX;

/* Flag bits for AIC_VERIFY_OPTS.flags. */
# define AIC_VERIFY_REQUIRE      0x0001 /* fail if the end-entity cert lacks AIC */
# define AIC_VERIFY_CHECK_SPKI   0x0002 /* enforce principalUid.keyHash match (default) */
# define AIC_VERIFY_VERIFY_DA    0x0004 /* verify DA signature (default) */
# define AIC_VERIFY_REPLAY       0x0008 /* anti-replay: reject reused nonces */
# define AIC_VERIFY_CHECK_SPIFFE 0x0010 /* enforce AIC -03 SPIFFE agentId mapping */
# define AIC_VERIFY_REQUIRE_PQC  0x0020 /* enforce AIC -03 RequirePQC policy */

typedef struct aic_verify_opts_st {
    unsigned int flags;
    AIC_REPLAY_CTX *replay; /* needed if AIC_VERIFY_REPLAY is set */
} AIC_VERIFY_OPTS;

/*
 * Verify the AIC of the end-entity certificate `cert` against the user
 * (principal) certificate that signed the DelegationAuthorization.
 *
 * `untrusted` supplies the candidate user certificates (may be NULL).
 * Returns:
 *    1  verified
 *    0  AIC present but verification failed
 *   -1  no AIC extension and AIC_VERIFY_REQUIRE not set (treated as skip)
 */
int AIC_verify_cert(X509 *cert, STACK_OF(X509) *untrusted,
                    const AIC_VERIFY_OPTS *opts);

/*
 * Verify the DA signature of `da` over the reconstructed DelegationAuthTBS
 * using `userPub` (the principal's public key). Low-level entry point.
 *
 * DA version negotiation is driven by the AIC version (see file header):
 * version 0 → tries v2 (when agentSPKI supplied) then v1; 1 → v1 only;
 * 2 → v2 only (fail-closed without agentSPKI). On success, *daVersion (may
 * be NULL) receives the version actually verified (1 or 2).
 */
int AIC_verify_da_ex(const AIC_DELEGATIONAUTH *da,
                     const AIC_PRINCIPALUID *pu,
                     const AIC *aic,            /* provides TBS fields + DA version */
                     EVP_PKEY *userPub,
                     const unsigned char *agentSPKI, size_t agentSPKILen,
                     int *daVersion);

/*
 * Verify the DA signature using the principal's DER SubjectPublicKeyInfo.
 * This is the entry point that also supports Composite ML-DSA principal keys
 * (OpenSSL 3.5 cannot decode a Composite ML-DSA SPKI into an EVP_PKEY).
 * `userSPKI` is the raw X.509 SubjectPublicKeyInfo of the principal cert.
 */
int AIC_verify_da_spki(const AIC_DELEGATIONAUTH *da,
                       const AIC_PRINCIPALUID *pu,
                       const AIC *aic,
                       const unsigned char *userSPKI, size_t userSPKILen,
                       const unsigned char *agentSPKI, size_t agentSPKILen,
                       int *daVersion);

/*
 * Verify an X.509 certificate signature using the issuer certificate.
 * Returns 1 on success, 0 on signature failure, -1 when the issuer public
 * key cannot be decoded. Supports classical, ML-DSA and Composite ML-DSA
 * signatures; Composite ML-DSA issuer SPKIs are parsed from the raw SPKI
 * because OpenSSL 3.5 cannot decode them into an EVP_PKEY.
 */
int AIC_verify_x509_cert_signature(X509 *cert, X509 *issuer);

/* True when the certificate carries a Composite ML-DSA SubjectPublicKeyInfo. */
int AIC_cert_has_composite_spki(X509 *cert);

/* True when issuer has a Composite ML-DSA SPKI whose OID matches the
 * subject certificate's signature algorithm OID. */
int AIC_check_composite_sig_alg_match(X509 *issuer, const X509 *subject);

/*
 * Legacy convenience entry: DA version 1 only (no AgentKeyBinding). Kept for
 * callers with pre-v0.6.0 AIC certificates. Equivalent to AIC_verify_da_ex()
 * with agentSPKI == NULL (version negotiation then only ever yields v1).
 */
int AIC_verify_da(const AIC_DELEGATIONAUTH *da,
                  const AIC_PRINCIPALUID *pu,
                  const AIC *aic,          /* provides TBS fields */
                  EVP_PKEY *userPub);

/*
 * Default verify callback for X509_STORE_CTX. Enables AIC verification for
 * the end-entity certificate (chain position 0) when ctx->param has the
 * AIC_VERIFY_REQUIRE flag set via X509_VERIFY_PARAM_set_aic_flags() (see
 * below). Otherwise it is a pass-through that leaves stock behaviour intact.
 */
int aic_verify_cb(int ok, X509_STORE_CTX *ctx);

/* X509_VERIFY_PARAM integration (small extension, param struct untouched). */
int X509_VERIFY_PARAM_set_aic_flags(X509_VERIFY_PARAM *param, unsigned int flags);
unsigned int X509_VERIFY_PARAM_get_aic_flags(const X509_VERIFY_PARAM *param);

/*
 * AIC -03 SPIFFE identifier mapping: when spiffe_id is non-empty, agent_id
 * must be either the exact legacy URI or the final path segment of that URI.
 * Empty spiffe_id is a no-op (returns 1).
 */
int AIC_validate_spiffe_agent_id(const char *spiffe_id, const char *agent_id);

/* Replay cache. */
AIC_REPLAY_CTX *AIC_replay_new(void);
void AIC_replay_free(AIC_REPLAY_CTX *ctx);
int AIC_replay_check(AIC_REPLAY_CTX *ctx, const unsigned char *nonce,
                     size_t nonce_len);

# ifdef __cplusplus
}
# endif

#endif
