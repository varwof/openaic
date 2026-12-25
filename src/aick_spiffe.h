/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

/* SPIFFE ID parsing / certificate SAN extraction (aic-verifier spiffe.go). */
#ifndef OPENAI_SRC_AICK_SPIFFE_H
#define OPENAI_SRC_AICK_SPIFFE_H

#include <stddef.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Parse a SPIFFE ID; trust_domain is malloc'd lowercase, path malloc'd. */
int aick_spiffe_parse(const char *id, char **trust_domain, char **path,
                      char *reason, size_t rn);

/* Canonical form: lowercase trust domain, path verbatim (malloc'd). */
char *aick_spiffe_canonical(const char *id);

/* Case-insensitive trust-domain equality, path verbatim. */
int aick_spiffe_equal(const char *a, const char *b);

/* First SAN URI with spiffe:// scheme (malloc'd); 0 found?  Returns 0 on
 * success and *out malloc'd, -1 otherwise. */
int aick_spiffe_extract_cert(X509 *cert, char **out);

/* Verify cert carries expected SPIFFE SAN (canonical compare). */
int aick_spiffe_verify_san(X509 *cert, const char *expected);

#ifdef __cplusplus
}
#endif

#endif
