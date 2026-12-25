/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_action.c — CLC action identity (§4.2 material projection, §4.3
 * ActionId, §6.4 Match).
 *
 * Reference behaviour: register/semantics match.go.  Undeclared fields carry
 * no identity, a missing declared field makes the action non-matchable, and
 * a comparison the language cannot decide is INDETERMINATE, never MATCH.
 */

#include "clc_profile_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aick_digest.h"

#define ACTION_ID_PREFIX "clc-action:1"
#define SUITE_JCS_SHA256 "jcs-sha256"

static int suite_valid(const char *suite) {
    return suite != NULL && strcmp(suite, SUITE_JCS_SHA256) == 0;
}

static const char *digest_alg_of(const char *suite) {
    return suite_valid(suite) ? CLC_DIGEST_ALG_SHA256 : "";
}

/* Last member with this key, matching Go's map decode (later duplicates win). */
static const cJSON *json_get_last(const cJSON *obj, const char *key) {
    const cJSON *found = NULL;
    if (obj == NULL || !cJSON_IsObject(obj)) {
        return NULL;
    }
    for (const cJSON *it = obj->child; it != NULL; it = it->next) {
        if (it->string != NULL && strcmp(it->string, key) == 0) {
            found = it;
        }
    }
    return found;
}

/* ── ActionId ─────────────────────────────────────────────────────────── */

void clc_action_id_init(clc_action_id_t *a) {
    memset(a, 0, sizeof *a);
    clc_digest_init(&a->digest);
}

void clc_action_id_clear(clc_action_id_t *a) {
    if (a == NULL) {
        return;
    }
    free(a->type);
    memset(a, 0, sizeof *a);
    clc_digest_init(&a->digest);
}

int clc_action_id_validate(const clc_action_id_t *a, char *reason, size_t rn) {
    if (a == NULL || a->type == NULL || a->type[0] == '\0') {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "action type required");
    }
    if (!suite_valid(a->suite)) {
        return clc_reason_set_detail(reason, rn, "action_suite", a->suite);
    }
    if (a->digest.alg[0] == '\0' || a->digest.vlen == 0) {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "action digest required");
    }
    if (strcmp(a->suite, SUITE_JCS_SHA256) == 0 && a->digest.vlen != 32) {
        return clc_reason_set_detail(
            reason, rn, "action_shape", "jcs-sha256 digest must be 32 bytes");
    }
    return 0;
}

int clc_action_id_parse(const char *s, clc_action_id_t *out, char *reason,
                        size_t rn) {
    clc_action_id_init(out);
    if (s == NULL) {
        return clc_reason_set_detail(reason, rn, "action_shape", "null");
    }
    char **parts = NULL;
    int n = clc_split_colon(s, &parts);
    if (n < 0) {
        return clc_reason_set(reason, rn, "action_shape");
    }
    int rc = 0;
    if (n != 5 || strcmp(parts[0], "clc-action") != 0 ||
        strcmp(parts[1], "1") != 0) {
        clc_reason_set_detail(reason, rn, "action_shape", s);
        rc = -1;
        goto done;
    }
    unsigned char *raw = NULL;
    size_t rlen = 0;
    if (clc_b64url_decode(parts[4], &raw, &rlen) != 0) {
        clc_reason_set_detail(reason, rn, "action_shape",
                              "digest is not base64url");
        rc = -1;
        goto done;
    }
    out->type = strdup(parts[2]);
    snprintf(out->suite, sizeof out->suite, "%s", parts[3]);
    snprintf(out->digest.alg, sizeof out->digest.alg, "%s",
             digest_alg_of(parts[3]));
    if (rlen > CLC_DIGEST_MAX_BYTES) {
        free(raw);
        clc_reason_set_detail(reason, rn, "action_shape",
                              "digest longer than supported");
        rc = -1;
        goto done;
    }
    memcpy(out->digest.value, raw, rlen);
    out->digest.vlen = rlen;
    free(raw);
    rc = clc_action_id_validate(out, reason, rn);
done:
    clc_split_free(parts, n > 0 ? n : 0);
    if (rc != 0) {
        clc_action_id_clear(out);
    }
    return rc;
}

int clc_action_id_string(const clc_action_id_t *a, char **out) {
    if (a == NULL || out == NULL) {
        return -1;
    }
    char *b64 = NULL;
    const char *type = a->type != NULL ? a->type : "";
    if (clc_b64url_encode(a->digest.value, a->digest.vlen, &b64) != 0) {
        return -1;
    }
    size_t need = strlen(ACTION_ID_PREFIX) + 1 + strlen(type) + 1 +
                  strlen(a->suite) + 1 + strlen(b64) + 1;
    char *s = malloc(need);
    if (s == NULL) {
        free(b64);
        return -1;
    }
    snprintf(s, need, "%s:%s:%s:%s", ACTION_ID_PREFIX, type, a->suite, b64);
    free(b64);
    *out = s;
    return 0;
}

/* ── action type definition ───────────────────────────────────────────── */

void clc_action_type_definition_init(clc_action_type_definition_t *d) {
    memset(d, 0, sizeof *d);
}

void clc_action_type_definition_clear(clc_action_type_definition_t *d) {
    if (d == NULL) {
        return;
    }
    free(d->type);
    for (size_t i = 0; d->material_fields != NULL && i < d->nmaterial_fields;
         i++) {
        free(d->material_fields[i]);
    }
    free(d->material_fields);
    memset(d, 0, sizeof *d);
}

int clc_action_type_definition_parse(const cJSON *v,
                                     clc_action_type_definition_t *out,
                                     char *reason, size_t rn) {
    clc_action_type_definition_init(out);
    if (v == NULL || !cJSON_IsObject(v)) {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "action type definition must be an object");
    }
    if (clc_json_has_duplicate_keys(v)) {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "duplicate object member");
    }
    const cJSON *type = cJSON_GetObjectItemCaseSensitive(v, "type");
    const cJSON *fields = cJSON_GetObjectItemCaseSensitive(v, "material_fields");
    if (!cJSON_IsString(type)) {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "action type required");
    }
    if (!cJSON_IsArray(fields)) {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "material_fields must be an array");
    }
    out->type = strdup(type->valuestring);
    size_t n = 0;
    for (const cJSON *it = fields->child; it != NULL; it = it->next) {
        n++;
    }
    out->material_fields = calloc(n ? n : 1, sizeof(char *));
    if (out->type == NULL || out->material_fields == NULL) {
        clc_action_type_definition_clear(out);
        return clc_reason_set(reason, rn, "out_of_memory");
    }
    for (const cJSON *it = fields->child; it != NULL; it = it->next) {
        if (!cJSON_IsString(it)) {
            clc_action_type_definition_clear(out);
            return clc_reason_set_detail(reason, rn, "action_shape",
                                         "material field must be a string");
        }
        char *field = strdup(it->valuestring);
        if (field == NULL) {
            clc_action_type_definition_clear(out);
            return clc_reason_set(reason, rn, "out_of_memory");
        }
        out->material_fields[out->nmaterial_fields++] = field;
    }
    int rc = clc_action_type_definition_validate(out, reason, rn);
    if (rc != 0) {
        clc_action_type_definition_clear(out);
    }
    return rc;
}

int clc_action_type_definition_validate(
    const clc_action_type_definition_t *d, char *reason, size_t rn) {
    if (d == NULL || d->type == NULL || d->type[0] == '\0') {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "action type required");
    }
    if (d->nmaterial_fields == 0) {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "declares no material fields");
    }
    for (size_t i = 0; i < d->nmaterial_fields; i++) {
        const char *f = d->material_fields[i];
        if (f == NULL || f[0] == '\0') {
            return clc_reason_set_detail(reason, rn, "action_shape",
                                         "empty material field name");
        }
        for (size_t j = 0; j < i; j++) {
            if (strcmp(d->material_fields[j], f) == 0) {
                return clc_reason_set_detail(reason, rn, "action_shape",
                                             "duplicate material field");
            }
        }
    }
    return 0;
}

/* ── material projection ─────────────────────────────────────────────── */

int clc_material_projection(const clc_action_type_definition_t *def,
                            const cJSON *action, cJSON **out, char *reason,
                            size_t rn) {
    if (clc_action_type_definition_validate(def, reason, rn) != 0) {
        return -1;
    }
    /* Go's map argument may be nil: a nil map has no keys, so every declared
     * field is simply absent (action_not_matchable), not a shape error. */
    if (action != NULL && !cJSON_IsObject(action)) {
        return clc_reason_set_detail(reason, rn, "action_shape",
                                     "action must be an object");
    }
    cJSON *proj = cJSON_CreateObject();
    if (proj == NULL) {
        return clc_reason_set(reason, rn, "out_of_memory");
    }
    for (size_t i = 0; i < def->nmaterial_fields; i++) {
        const char *field = def->material_fields[i];
        const cJSON *value = json_get_last(action, field);
        if (value == NULL) {
            char detail[256];
            snprintf(detail, sizeof detail,
                     "material field %s absent for %s", field, def->type);
            cJSON_Delete(proj);
            return clc_reason_set_detail(reason, rn, "action_not_matchable",
                                         detail);
        }
        cJSON_AddItemToObject(proj, field, cJSON_Duplicate(value, 1));
    }
    *out = proj;
    return 0;
}

int clc_compute_action_id(const clc_action_type_definition_t *def,
                          const char *suite, const cJSON *action,
                          clc_action_id_t *out, char *reason, size_t rn) {
    clc_action_id_init(out);
    if (clc_action_type_definition_validate(def, reason, rn) != 0) {
        return -1;
    }
    if (!suite_valid(suite)) {
        return clc_reason_set_detail(reason, rn, "action_suite", suite);
    }
    cJSON *proj = NULL;
    if (clc_material_projection(def, action, &proj, reason, rn) != 0) {
        return -1;
    }
    clc_digest_t d;
    int rc = clc_digest_of(proj, &d, reason, rn);
    cJSON_Delete(proj);
    if (rc != 0) {
        return -1;
    }
    out->type = strdup(def->type);
    snprintf(out->suite, sizeof out->suite, "%s", suite);
    out->digest = d;
    return 0;
}

static int str_cmp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

int clc_material_field_digest(const clc_action_type_definition_t *def,
                              const cJSON *action, char ***out, size_t *nout,
                              char *reason, size_t rn) {
    cJSON *proj = NULL;
    if (clc_material_projection(def, action, &proj, reason, rn) != 0) {
        return -1;
    }
    size_t n = 0;
    for (const cJSON *it = proj->child; it != NULL; it = it->next) {
        n++;
    }
    const char **keys = calloc(n ? n : 1, sizeof(char *));
    char **res = calloc(n ? n : 1, sizeof(char *));
    if (keys == NULL || res == NULL) {
        free(keys);
        free(res);
        cJSON_Delete(proj);
        return clc_reason_set(reason, rn, "out_of_memory");
    }
    size_t i = 0;
    for (const cJSON *it = proj->child; it != NULL; it = it->next) {
        keys[i++] = it->string;
    }
    qsort(keys, n, sizeof(char *), str_cmp);
    for (size_t k = 0; k < n; k++) {
        const cJSON *value = json_get_last(proj, keys[k]);
        clc_digest_t d;
        if (clc_digest_of(value, &d, reason, rn) != 0) {
            for (size_t j = 0; j < k; j++) {
                free(res[j]);
            }
            free(res);
            free(keys);
            cJSON_Delete(proj);
            return -1;
        }
        char hex[65];
        aick_hex_encode(d.value, d.vlen, hex);
        size_t need = strlen(keys[k]) + 1 + strlen(hex) + 1;
        res[k] = malloc(need);
        if (res[k] == NULL) {
            for (size_t j = 0; j < k; j++) {
                free(res[j]);
            }
            free(res);
            free(keys);
            cJSON_Delete(proj);
            return clc_reason_set(reason, rn, "out_of_memory");
        }
        snprintf(res[k], need, "%s:%s", keys[k], hex);
    }
    free(keys);
    cJSON_Delete(proj);
    *out = res;
    *nout = n;
    return 0;
}

/* ── Match ───────────────────────────────────────────────────────────── */

const char *clc_match(const clc_action_id_t *observed,
                      const clc_action_id_t *evidence) {
    char reason[256];
    if (clc_action_id_validate(observed, reason, sizeof reason) != 0 ||
        clc_action_id_validate(evidence, reason, sizeof reason) != 0) {
        return "INDETERMINATE";
    }
    if (strcmp(observed->type, evidence->type) != 0 ||
        strcmp(observed->suite, evidence->suite) != 0) {
        return "INDETERMINATE";
    }
    return clc_digest_equal(&observed->digest, &evidence->digest)
               ? "MATCH"
               : "NOT_EQUIVALENT";
}

int clc_action_mapping_profile_pinned(
    const clc_action_mapping_profile_t *p) {
    return p != NULL && p->id != NULL && p->id[0] != '\0' &&
           clc_digest_usable(&p->digest);
}

const char *clc_map_and_match(const clc_action_mapping_profile_t *profile,
                              clc_action_projector_fn projector,
                              const clc_action_id_t *evidence,
                              const clc_action_id_t *expected) {
    if (!clc_action_mapping_profile_pinned(profile) || projector == NULL ||
        evidence == NULL || expected == NULL) {
        return "INDETERMINATE";
    }
    clc_action_id_t projected;
    clc_action_id_init(&projected);
    char reason[256];
    int rc = projector(profile, evidence, &projected, reason, sizeof reason);
    const char *verdict = "INDETERMINATE";
    if (rc == 0 &&
        strcmp(projected.type, expected->type) == 0 &&
        strcmp(projected.suite, expected->suite) == 0) {
        verdict = clc_match(expected, &projected);
    }
    clc_action_id_clear(&projected);
    return verdict;
}
