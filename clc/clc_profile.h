/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_profile.h — CLC profile helpers for the public SDK: digests, RFC 3339
 * instants, and action identity (§4.2/§4.3/§6.4).
 *
 * The evidence profile / requirement / decision context / source chain /
 * obligation discharge declarations live in the enterprise companion.
 */

#ifndef CLC_CLC_PROFILE_H
#define CLC_CLC_PROFILE_H

#include <stddef.h>

#include <cJSON.h>

#include "clc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── digests ─────────────────────────────────────────────────────────────
 * The JSON form is {"alg":"sha-256","value":"<standard base64>"}, the same
 * shape register/semantics Digest carries. */

#define CLC_DIGEST_ALG_SHA256 "sha-256"
#define CLC_DIGEST_MAX_BYTES 64

typedef struct {
    char alg[16];
    unsigned char value[CLC_DIGEST_MAX_BYTES];
    size_t vlen;
} clc_digest_t;

void clc_digest_init(clc_digest_t *d);
int clc_digest_usable(const clc_digest_t *d);
int clc_digest_equal(const clc_digest_t *a, const clc_digest_t *b);
/* SHA-256 over the JCS canonical encoding of v. */
int clc_digest_of(const cJSON *v, clc_digest_t *out, char *reason, size_t rn);
/* The digest's JSON form (caller owns the returned value). */
cJSON *clc_digest_to_json(const clc_digest_t *d);
int clc_digest_from_json(const cJSON *v, clc_digest_t *out);

/* ── instants (RFC 3339) ─────────────────────────────────────────────────
 * A parsed instant keeps whether it carried the Z designator: Go's
 * time.Parse gives UTC for "Z" but a fixed zone for "+00:00", and the
 * context validation distinguishes them. */

typedef struct {
    int valid;
    long long sec; /* Unix seconds */
    int nsec;      /* 0..999999999 */
    int utc_z;     /* 1 when the input ended in Z */
} clc_time_t;

int clc_time_parse_rfc3339(const char *s, clc_time_t *out);
/* -1, 0 or 1. */
int clc_time_cmp(const clc_time_t *a, const clc_time_t *b);
/* RFC3339Nano spelling Go emits for time.Time JSON (UTC). Caller frees. */
char *clc_time_format_rfc3339nano(const clc_time_t *t);

/* ── action identity (§4.2/§4.3/§6.4) ────────────────────────────────── */

typedef struct {
    char *type; /* owned */
    char suite[32];
    clc_digest_t digest;
} clc_action_id_t;

void clc_action_id_init(clc_action_id_t *a);
void clc_action_id_clear(clc_action_id_t *a);
int clc_action_id_validate(const clc_action_id_t *a, char *reason, size_t rn);
int clc_action_id_parse(const char *s, clc_action_id_t *out, char *reason,
                        size_t rn);
/* Renders clc-action:1:<type>:<suite>:<b64url>.  Caller frees *out. */
int clc_action_id_string(const clc_action_id_t *a, char **out);

/* The declared material field set of one action type. */
typedef struct {
    char *type; /* owned */
    char **material_fields; /* owned strings */
    size_t nmaterial_fields;
} clc_action_type_definition_t;

void clc_action_type_definition_init(clc_action_type_definition_t *d);
void clc_action_type_definition_clear(clc_action_type_definition_t *d);
int clc_action_type_definition_parse(const cJSON *v,
                                     clc_action_type_definition_t *out,
                                     char *reason, size_t rn);
int clc_action_type_definition_validate(
    const clc_action_type_definition_t *d, char *reason, size_t rn);

int clc_material_projection(const clc_action_type_definition_t *def,
                            const cJSON *action, cJSON **out, char *reason,
                            size_t rn);
int clc_compute_action_id(const clc_action_type_definition_t *def,
                          const char *suite, const cJSON *action,
                          clc_action_id_t *out, char *reason, size_t rn);
/* Sorted "field:<hex sha-256>" entries.  Caller frees each string and the
 * array. */
int clc_material_field_digest(const clc_action_type_definition_t *def,
                              const cJSON *action, char ***out, size_t *nout,
                              char *reason, size_t rn);

/* "MATCH" | "NOT_EQUIVALENT" | "INDETERMINATE" */
const char *clc_match(const clc_action_id_t *observed,
                      const clc_action_id_t *evidence);

/* A relying-party-pinned mapping profile and the projector it enables. */
typedef struct {
    const char *id;
    clc_digest_t digest;
} clc_action_mapping_profile_t;

typedef int (*clc_action_projector_fn)(const clc_action_mapping_profile_t *p,
                                        const clc_action_id_t *in,
                                        clc_action_id_t *out, char *reason,
                                        size_t rn);

int clc_action_mapping_profile_pinned(const clc_action_mapping_profile_t *p);
const char *clc_map_and_match(const clc_action_mapping_profile_t *profile,
                              clc_action_projector_fn projector,
                              const clc_action_id_t *evidence,
                              const clc_action_id_t *expected);

#ifdef __cplusplus
}
#endif

#endif /* CLC_CLC_PROFILE_H */
