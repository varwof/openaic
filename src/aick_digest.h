/* SPDX-License-Identifier: Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

/* Shared cryptographic primitives for the evidence path (DecisionRecord +
 * DSSE envelope): SHA-256, lowercase hex, and standard base64.  Kept
 * OpenSSL-free so the record/envelope modules link with only libm, like the
 * decision kernel.  Standard base64 is what Go's encoding/json emits for
 * []byte (the digest value and the DSSE payload/signature fields). */

#ifndef OPENAI_SRC_AICK_DIGEST_H
#define OPENAI_SRC_AICK_DIGEST_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void aick_sha256(const unsigned char *p, size_t n, unsigned char out[32]);

/* Lowercase hex; out must hold 2*n + 1 bytes. */
void aick_hex_encode(const unsigned char *p, size_t n, char *out);

/* Decode standard base64 (with padding).  *out is malloc'd, *olen set.
 * Returns 0 on success, -1 on malformed input. */
int aick_b64std_decode(const char *s, size_t n, unsigned char **out,
                       size_t *olen);

/* Encode standard base64 with padding.  *out is malloc'd, NUL-terminated.
 * Returns 0 on success, -1 on allocation failure. */
int aick_b64std_encode(const unsigned char *p, size_t n, char **out);

#ifdef __cplusplus
}
#endif

#endif /* OPENAI_SRC_AICK_DIGEST_H */
