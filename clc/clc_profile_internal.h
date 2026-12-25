/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_profile_internal.h — helpers shared by the CLC profile translation
 * units.  Not part of the public API.
 */

#ifndef CLC_CLC_PROFILE_INTERNAL_H
#define CLC_CLC_PROFILE_INTERNAL_H

#include <stddef.h>

#include <cJSON.h>

#include "clc_profile.h"

int clc_reason_set(char *reason, size_t rn, const char *code);
int clc_reason_set_detail(char *reason, size_t rn, const char *code,
                          const char *detail);

/* strings.Split(s, ":") with empty parts preserved.  Returns the number of
 * parts (> 0) and fills owned strings, or -1 on allocation failure. */
int clc_split_colon(const char *s, char ***out);
void clc_split_free(char **parts, int n);

/* Go strconv.Atoi on a 64-bit int: optional sign, at least one digit, no
 * overflow.  Returns 0 on success. */
int clc_strict_int(const char *s, long long *out);

/* True when the JSON value (at any depth) repeats an object member name. */
int clc_json_has_duplicate_keys(const cJSON *v);

/* Presence by key, independent of the value (a JSON null member is present). */
int clc_json_key_present(const cJSON *obj, const char *key);

/* Go's time.Time.IsZero: exactly 0001-01-01T00:00:00Z. */
int clc_time_is_zero(const clc_time_t *t);

/* Raw (unpadded) base64url.  *out is malloc'd / NUL-terminated. */
int clc_b64url_encode(const unsigned char *p, size_t n, char **out);
int clc_b64url_decode(const char *s, unsigned char **out, size_t *outlen);

#endif /* CLC_CLC_PROFILE_INTERNAL_H */
