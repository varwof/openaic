/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc.h — C implementation of the CLC-v1 capability language core
 * authorization semantics, aligned to revision CLC-1.20.
 *
 * Reference behaviour is the Go package `github.com/varwof/register/semantics`
 * (const CLCRevision = "CLC-1.20").  Bytes are kept compatible: numbers compare
 * as IEEE-754 doubles, arrays are enum membership sets, objects recurse per key
 * with key closure, and the digest path uses RFC 8785 (JCS) canonical form.
 *
 * JSON dependency: cJSON (already vendored in ../lib/cjson).  Params,
 * param_bounds and operation params are represented as parsed cJSON trees.
 * This module has NO OpenSSL dependency.
 *
 * Alignment is verified by test/clc_vectors.c, which consumes the register
 * conformance corpus at ../capability/data/_vectors/clc-v1 (JSON files).
 */

#ifndef CLC_CLC_H
#define CLC_CLC_H

#include <stddef.h>
#include <stdint.h>

#include <cJSON.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The language revision this implementation declares and evaluates. */
#define CLC_REVISION_STRING "CLC-1.20"

/* Verdict values (§8/§9.3; three-valued since rev CLC-1.3). */
typedef enum {
    CLC_VERDICT_ALLOW = 0,
    CLC_VERDICT_DENY = 1,
    CLC_VERDICT_ALLOW_UNRESOLVED = 2
} clc_verdict_t;

/* Reason codes.  Names match the Go error strings 1:1. */
typedef enum {
    CLC_OK = 0,
    CLC_E_UNSUPPORTED_WILDCARD,
    CLC_E_INVALID_CAPABILITY_ID,
    CLC_E_MISSING_CAPABILITY_ID,
    CLC_E_INVALID_CONSTRAINT,
    CLC_E_INVALID_PARAMS_NULL,
    CLC_E_PARAMS_MISSING,
    CLC_E_UNDECLARED_PARAM,
    CLC_E_CAPABILITY_NOT_AUTHORIZED,
    CLC_E_UNKNOWN_CONSTRAINT,
    CLC_E_DIFFERENT_NAMESPACE,
    CLC_E_LITERAL_MISMATCH,
    CLC_E_WILDCARD_REQUIRES_TRAILING_SEGMENT,
    CLC_E_PARAMS_EXCEED_GRANT,
    CLC_E_EMPTY_BOUND_DENIES_CLASS,
    CLC_E_NOT_IN_ENUM,
    CLC_E_NO_OVERLAP,
    CLC_E_ABSENT_SOURCE,
    CLC_E_INVALID_PARAMS_DUPLICATE_KEY,
    CLC_E_INVALID_PARAMS_NUMBER,
    CLC_E_INVALID_PARAMS_SIZE,
    CLC_E_INVALID_PARAMS_BINDING,
    CLC_E_PARAMS_CARDINALITY,
    CLC_E_PARAMS_OUT_OF_RANGE,
    CLC_E_PARAMS_NOT_MULTIPLE,
    CLC_E_UNSUPPORTED_LANGUAGE_REVISION,
    CLC_E_CHILD_EXCEEDS_PARENT,
    CLC_E_PARAMS_NOT_NARROWER,
    CLC_E_INVALID_RESOLUTION,
    CLC_E_INVALID_TIMESTAMP,
    CLC_E_OBLIGATION_UNKNOWN,
    CLC_E_OBLIGATION_SHAPE,
    CLC_E_BAD_CONTENT,          /* malformed JSON / internal traversal error */
    CLC_E_CONSTRAINT_VIOLATED   /* core-evaluated constraint fails at runtime
                                 * (§8.1): reason carries e.g. "max_rows:violated" */
} clc_err_t;

/* A JSON value; params/param_bounds are cJSON objects (NULL or object). */
typedef cJSON clc_json;

/* Grant: one principal's authorization of a capability (§3). */
typedef struct {
    char   *id;                 /* owned; capability id */
    cJSON  *params;             /* owned; object or NULL */
    cJSON  *param_bounds;       /* owned; object or NULL */
    char  **constraints;        /* owned array of owned strings */
    size_t  nconstraints;
} clc_grant_t;

/* Operation: a concrete action request (§3). */
typedef struct {
    char  *id;
    cJSON *params;
} clc_operation_t;

/* Decision: output of the authorization function (§8/§9.3). */
typedef struct {
    clc_verdict_t verdict;
    char  *reason;              /* owned; canonically "<code>" possibly ": detail" */
    char **unresolved;          /* owned; sorted, deduped (§8.4) */
    size_t nunresolved;
} clc_decision_t;

/* Resolution: a consumer's per-obligation report to clc_resolve (§8.5). */
typedef struct {
    const char *constraint;
    const char *status;         /* "satisfied" | "violated" | "unknown" */
} clc_resolution_t;

/* ── revision / misc ─────────────────────────────────────────────────── */

/* Reports whether an input declaring the given revision may be evaluated
 * (§12.1): same major, minor <= ours. */
int clc_revision_compatible(const char *input_revision);

/* Canonical reason: everything before the first ':' (§9.4 prefixes). */
void clc_canonical_reason(const char *reason, char *out, size_t outlen);

const char *clc_reason_string(int code);
const char *clc_verdict_string(clc_verdict_t v);

/* ── JSON ↔ C: RFC 8785 (JCS) canonical serialization ──────────────────
 * clc_jcs emits the canonical form of a finite cJSON tree.  *out is malloc'd
 * (caller free()).  Returns CLC_OK, or CLC_E_INVALID_PARAMS_NUMBER when a
 * number is non-finite. */
int clc_jcs(const cJSON *v, char **out, size_t *outlen);

/* ── grant / operation lifecycle (ownership helpers) ─────────────────── */
void clc_grant_init(clc_grant_t *g);
void clc_grant_clear(clc_grant_t *g);
int  clc_grant_set_id(clc_grant_t *g, const char *id);
int  clc_grant_set_params(clc_grant_t *g, cJSON *params);        /* takes ownership */
int  clc_grant_set_param_bounds(clc_grant_t *g, cJSON *bounds);  /* takes ownership */
int  clc_grant_add_constraint(clc_grant_t *g, const char *c);

void clc_operation_init(clc_operation_t *op);
void clc_operation_clear(clc_operation_t *op);
int  clc_operation_set_id(clc_operation_t *op, const char *id);
int  clc_operation_set_params(clc_operation_t *op, cJSON *params); /* takes ownership */

clc_decision_t *clc_decision_alloc(void);
void clc_decision_free(clc_decision_t *d);

/* ── input-boundary validation (§2, §3, §5.2, §6.2, §6.5) ──────────────
 * All validation entrypoints return CLC_OK or a reason code and, on failure,
 * fill `reason` with a detail string ("<code>" or "<code>: detail"). */
int clc_validate_capability_id(const char *id);
/* §3 scheme grammar, shared with constraints and capability ids (P7). */
int clc_scheme_valid(const char *scheme);
int clc_validate_grant_params(const cJSON *params, char *reason, size_t rn);
int clc_validate_operation_params(const cJSON *params, char *reason, size_t rn);
int clc_validate_param_bounds(const cJSON *bounds, const cJSON *params,
                              char *reason, size_t rn);
/* Raw JSON text params boundary check (§6.2) — duplicate keys, number shape,
 * depth/size caps and malformed Unicode are preserved. */
int clc_validate_raw_params(const char *raw, char *reason, size_t rn);

/* ── core relations ─────────────────────────────────────────────────────
 * clc_entails: does grant cover the operation (§5, §9.1) — 1 entails,
 * 0 not (reason set). */
int clc_entails(const clc_grant_t *grant, const clc_operation_t *op,
                char *reason, size_t rn);
/* clc_intersect: §6/§7 merge of several grants into one effective grant.
 * Returns CLC_OK and fills *out (caller clears), or a reason code. */
int clc_intersect(const clc_grant_t *grants, size_t n, clc_grant_t *out,
                  char *reason, size_t rn);
/* clc_contains: child grant inside parent's declared boundary (§13.4). */
int clc_contains(const clc_grant_t *parent, const clc_grant_t *child,
                 char *reason, size_t rn);
/* clc_authorize_with_chain: adjacent Contains + authorize against the
 * intersect (§13.11). */
clc_decision_t *clc_authorize_with_chain(const clc_grant_t *chain, size_t n,
                                         const clc_operation_t *op);

/* §7.1 chain-constraint projection: the normalized (deduped, lexically
 * sorted) union of every constraint string carried by the grants in chain.
 * *outh holds malloc'd owned strings in *out; the caller frees each and then
 * free(*out).  An empty chain fails closed with CLC_E_ABSENT_SOURCE. */
int clc_constraint_union(const clc_grant_t *chain, size_t n,
                         char ***out, size_t *nout,
                         char *reason, size_t rn);
/* §6.5 scheme-default materialization: for every key the operation omits that
 * the grant declares (params ∪ param_bounds) and the scheme gives a default
 * for, the default is injected before evaluation.  A default never adds a key
 * the grant does not declare.  Fills *out (caller must clc_operation_init).
 * Precedence: explicit > default > absent. */
int clc_materialize_defaults(const clc_grant_t *grant,
                             const clc_operation_t *op,
                             const cJSON *defaults, clc_operation_t *out);

/* ── decisions (§8, §9, §8.4/§8.5) ────────────────────────────────────── */
clc_decision_t *clc_authorize(const clc_grant_t *effective_grant,
                              const clc_operation_t *op);
/* §9.3 multi-grant aggregation (rev CLC-1.3): any-allowing grant authorizes;
 * residual obligations union across covering-and-allowing grants. */
clc_decision_t *clc_authorize_set(const clc_grant_t *grants, size_t n,
                                  const clc_operation_t *op);
/* Normative entrypoint for a caller holding raw params text (§6.2). */
clc_decision_t *clc_authorize_json_text(const clc_grant_t *grants, size_t n,
                                        const char *op_id, const char *raw_params);

/* §8.5 residual-obligation consumer loop.  now is an RFC3339 UTC instant or
 * NULL for absent.  Terminal deny/allow pass through unchanged. */
clc_decision_t *clc_resolve(const clc_decision_t *d,
                            const clc_resolution_t *res, size_t nr,
                            const char *now_rfc3339_utc);

/* ── §6.7 declared parameter domains (rev CLC-1.19) ────────���───────────
 * A declaration normalizes values before the ordinary relations run:
 * quantity -> number; decimal-string / subdomain / path-prefix are compared
 * by their domain and then neutralized.  Undefined domain names fail closed
 * with unsupported_domain. */
typedef struct {
    const char *name;   /* bound | enum | exact | quantity |
                           decimal-string | subdomain | path-prefix */
    const char *unit;   /* quantity 的单位；其他为 NULL */
} clc_domain_spec_t;

typedef struct {
    const char *param;
    clc_domain_spec_t spec;
} clc_domain_entry_t;

typedef struct {
    const clc_domain_entry_t *entries;
    size_t n;
} clc_domain_map_t;

/* 比较 parent 是否覆盖 child（单个 string-shaped domain）。
 * 成功返回 CLC_OK；失败返回原因码并填写 reason。 */
int clc_domain_covers(const char *domain, const cJSON *parent,
                      const cJSON *child, char *reason, size_t rn);
/* 就地归一化 params（修改 cJSON 对象）。 */
int clc_normalize_for_domains(cJSON *params, const clc_domain_map_t *dm,
                              char *reason, size_t rn);
int clc_entails_with_domains(const clc_grant_t *grant,
                             const clc_operation_t *op,
                             const clc_domain_map_t *dm,
                             char *reason, size_t rn);
int clc_contains_with_domains(const clc_grant_t *parent,
                              const clc_grant_t *child,
                              const clc_domain_map_t *parent_dom,
                              const clc_domain_map_t *child_dom,
                              char *reason, size_t rn);
clc_decision_t *clc_authorize_set_with_domains(const clc_grant_t *grants,
                                               size_t n,
                                               const clc_operation_t *op,
                                               const clc_domain_map_t *dm);

/* ── constraints (§8.1) ──────────────────────────────────────────────── */
int clc_validate_constraint(const char *c, char *reason, size_t rn);
int clc_check_constraint(const char *c, const clc_operation_t *op,
                         char *reason, size_t rn);

#ifdef __cplusplus
}
#endif

#endif /* CLC_CLC_H */