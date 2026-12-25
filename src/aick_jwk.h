/* SPDX-License-Identifier: Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

/* JWK / JWKS public-key decoding for AIC-JWT (aicjwt/keyhash.go JWKToPublic).
 * Supports EC P-256/P-384/P-521, RSA, OKP Ed25519, and AKP ML-DSA-44/65/87. */
#ifndef OPENAI_SRC_AICK_JWK_H
#define OPENAI_SRC_AICK_JWK_H

#include <cJSON.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Decode one public JWK object to an EVP_PKEY.  Returns NULL on malformed or
 * unsupported input. */
EVP_PKEY *aick_jwk_to_pkey(const cJSON *jwk);

/* Find a key by kid in a JWKS object ({"keys":[...]}) or a single JWK object.
 * Returns a newly referenced EVP_PKEY (caller EVP_PKEY_free) or NULL. */
EVP_PKEY *aick_jwks_find_key(const cJSON *jwks, const char *kid);

/* certjwk.go / keyhash.go public helpers. */
cJSON *aick_pkey_to_jwk(EVP_PKEY *key, char *reason, size_t rn);
int aick_jwk_thumbprint(const cJSON *jwk, char *out, size_t cap);
int aick_cert_to_jwk(X509 *cert, cJSON **out, char *reason, size_t rn);
int aick_cert_to_jwks_json(X509 **certs, size_t n, char **out,
                           char *reason, size_t rn);
int aick_spki_hash(const unsigned char *spki, size_t len, const char *hash_alg,
                   char *out, size_t cap);
int aick_pkey_key_hash(EVP_PKEY *key, const char *hash_alg,
                       char *out, size_t cap);
int aick_cert_key_hash(X509 *cert, const char *hash_alg,
                       char *out, size_t cap);
int aick_jose_alg_for_pkey(EVP_PKEY *key, char *out, size_t cap);
int aick_jose_alg_for_spki(const unsigned char *spki, size_t len,
                           char *out, size_t cap);

/* PrincipalKeyMaterial (credential bundle): X5C certs + JWK map with
 * LookupByBinding(p.HashAlg, p.KeyHash) semantics. */
typedef struct aick_principal_material aick_principal_material_t;
aick_principal_material_t *aick_principal_material_new(void);
void aick_principal_material_free(aick_principal_material_t *m);
int aick_principal_material_add_cert(aick_principal_material_t *m, X509 *cert);
int aick_principal_material_add_jwk(aick_principal_material_t *m,
                                    const cJSON *jwk);
EVP_PKEY *aick_principal_material_lookup_by_binding(
    const aick_principal_material_t *m, const char *hash_alg,
    const char *key_hash);

/* Fallback binding lookup over a JWKS document (jkt thumbprint for "jkt",
 * SPKI hash via x5c cert or reconstructed public key otherwise). */
EVP_PKEY *aick_jwks_find_by_binding(const cJSON *jwks, const char *hash_alg,
                                    const char *key_hash);

#ifdef __cplusplus
}
#endif

#endif
