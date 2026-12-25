/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * jcs-priv.h — internal RFC 8785 (JCS) helpers shared by jcs.c and clc.c.
 * Not installed; the public surface is clc/clc.h.
 */

#ifndef CLC_JCS_PRIV_H
#define CLC_JCS_PRIV_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Growable UTF-8/ASCII byte buffer used to assemble canonical text. */
typedef struct {
    char *p;
    size_t len;
    size_t cap;
    int oom; /* set when an append could not be satisfied; never cleared */
} jcs_buf;

void  jcs_buf_init(jcs_buf *b);
void  jcs_buf_free(jcs_buf *b);
int   jcs_buf_reserve(jcs_buf *b, size_t extra);
void  jcs_buf_append(jcs_buf *b, const char *s, size_t n);
void  jcs_buf_appendc(jcs_buf *b, char c);

/* RFC 8785 §3.2.2.2 string escaping.  Returns 0 on success, -1 if s (of len n)
 * is not valid UTF-8 (JCS has no representation for it). */
int jcs_write_canonical_string(jcs_buf *b, const char *s, size_t n);

/*
 * Render IEEE-754 double per ECMAScript Number::toString (RFC 8785 §3.2.2.3).
 * `out` must hold at least 32 bytes.  Returns the byte length written, or -1
 * for NaN/±Inf (unrepresentable).  Never emits trailing ".0"; -0 becomes "0".
 */
int jcs_format_float(double f, char *out, size_t cap);

/* UTF-16 code-unit ordering (§3.2.3).  Returns a<0 / a>b / a==b. */
int jcs_utf16_cmp(const char *a, size_t an, const char *b, size_t bn);

/* Valid UTF-8, refusing the surrogate half ED A0..BF 80..BF form. */
int jcs_valid_utf8(const char *s, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* CLC_JCS_PRIV_H */