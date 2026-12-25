/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_test.c — standalone unit tests for the CLC-v1 C core (no OpenSSL).
 *   cc -o build/clc_test test/clc_test.c clc/clc.c clc/jcs.c \
 *          lib/cjson/cJSON.c -Iclc -Ilib/cjson -lm
 * Full conformance is covered by test/clc_vectors.c against the corpus.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cJSON.h>

#include "clc.h"

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); failures++; } \
    else { printf("ok:   %s\n", msg); } \
} while (0)

static void test_revision(void) {
    CHECK(clc_revision_compatible("CLC-1.20") == 1, "same revision compatible");
    CHECK(clc_revision_compatible("CLC-1.19") == 1, "older minor compatible");
    CHECK(clc_revision_compatible("CLC-1.21") == 0, "newer minor incompatible");
    CHECK(clc_revision_compatible("CLC-2.0") == 0, "major bump incompatible");
    CHECK(clc_revision_compatible("garbage") == 0, "malformed revision rejected");
}

static void test_reason(void) {
    char out[96];
    clc_canonical_reason("no_overlap", out, sizeof out);
    CHECK(strcmp(out, "no_overlap") == 0, "bare code passes through");
    clc_canonical_reason("invalid_params_number: 1e400", out, sizeof out);
    CHECK(strcmp(out, "invalid_params_number") == 0, "detail stripped at colon");
    clc_canonical_reason("", out, sizeof out);
    CHECK(out[0] == '\0', "empty reason stays empty");
    CHECK(strcmp(clc_reason_string(CLC_E_NO_OVERLAP), "no_overlap") == 0,
          "reason table lines up with Go error strings");
}

static void test_capability_id(void) {
    CHECK(clc_validate_capability_id("std/database-v1:query:SELECT") == CLC_OK,
          "well-formed capability id accepted");
    CHECK(clc_validate_capability_id("") == CLC_E_MISSING_CAPABILITY_ID,
          "empty id missing");
    CHECK(clc_validate_capability_id("std/database-v1:*") ==
              CLC_E_UNSUPPORTED_WILDCARD,
          "trailing bare wildcard segment rejected");
    CHECK(clc_validate_capability_id("std/database-v1:q*") ==
              CLC_E_UNSUPPORTED_WILDCARD,
          "partial segment wildcard unsupported");
    CHECK(clc_validate_capability_id("std/database-v1:q*:x") ==
              CLC_E_UNSUPPORTED_WILDCARD,
          "wildcard in non-last segment unsupported");
    CHECK(clc_validate_capability_id("std/database-v1:**") ==
              CLC_E_UNSUPPORTED_WILDCARD,
          "collapsed double-star rejected");
    CHECK(clc_validate_capability_id("std/database-v1:q[{x}]") ==
              CLC_E_UNSUPPORTED_WILDCARD,
          "brace/bracket shapes rejected");
    CHECK(clc_validate_capability_id("nope") != CLC_OK,
          "id without product-v rejected");
}

static void test_raw_params(void) {
    char reason[512];
    CHECK(clc_validate_raw_params("{\"limit\":100,\"tag\":\"x\"}",
                                  reason, sizeof reason) == CLC_OK,
          "well-formed raw params accepted");
    CHECK(clc_validate_raw_params("{\"limit\":100,\"limit\":150}",
                                  reason, sizeof reason) ==
              CLC_E_INVALID_PARAMS_DUPLICATE_KEY,
          "duplicate raw key rejected");
    CHECK(clc_validate_raw_params("{\"limit\":1e400}", reason, sizeof reason) ==
              CLC_E_INVALID_PARAMS_NUMBER,
          "non-finite raw number rejected");
    CHECK(clc_validate_raw_params("{\"s\":\"x\"} trailing", reason,
                                  sizeof reason) ==
              CLC_E_INVALID_PARAMS_NUMBER,
          "trailing token rejected");
    CHECK(clc_validate_raw_params("{", reason, sizeof reason) ==
              CLC_E_INVALID_PARAMS_NUMBER,
          "unterminated raw object rejected");
}

static void test_entails(void) {
    char reason[512];
    clc_grant_t g;
    clc_operation_t op;
    clc_grant_init(&g);
    clc_operation_init(&op);
    clc_grant_set_id(&g, "std/database-v1:query:SELECT");
    clc_operation_set_id(&op, "std/database-v1:query:SELECT");
    clc_operation_set_params(
        &op, cJSON_Parse("{\"limit\":50}"));
    clc_grant_set_params(&g, cJSON_Parse("{\"limit\":100}"));
    CHECK(clc_entails(&g, &op, reason, sizeof reason) == 1,
          "grant covers smaller scalar");
    clc_operation_set_params(
        &op, cJSON_Parse("{\"limit\":150}"));
    CHECK(clc_entails(&g, &op, reason, sizeof reason) == 0 &&
              strstr(reason, "params_exceed_grant") != NULL,
          "grant rejects larger scalar");
    clc_operation_set_id(&op, "std/database-v1:admin:DDL");
    CHECK(clc_entails(&g, &op, reason, sizeof reason) == 0 &&
              strstr(reason, "different_namespace") != NULL,
          "different action class is a different namespace");
    clc_grant_clear(&g);
    clc_operation_clear(&op);
}

static void test_constraint(void) {
    char reason[512];
    CHECK(clc_validate_constraint("varwof/constraint-v1:max_rows:100",
                                  reason, sizeof reason) == CLC_OK,
          "valid max_rows constraint");
    clc_operation_t op;
    clc_operation_init(&op);
    clc_operation_set_id(&op, "std/database-v1:query:SELECT");
    clc_operation_set_params(&op, cJSON_Parse("{\"max_rows\":101}"));
    CHECK(clc_check_constraint("varwof/constraint-v1:max_rows:100",
                               &op, reason, sizeof reason) ==
              CLC_E_CONSTRAINT_VIOLATED,
          "max_rows violated at runtime");
    clc_operation_set_params(&op, cJSON_Parse("{\"max_rows\":99}"));
    CHECK(clc_check_constraint("varwof/constraint-v1:max_rows:100",
                               &op, reason, sizeof reason) == CLC_OK,
          "max_rows satisfied at runtime");
    clc_operation_clear(&op);
}

static void test_constraint_union(void) {
    char reason[512];
    clc_grant_t a, b, c;
    clc_grant_init(&a);
    clc_grant_init(&b);
    clc_grant_init(&c);
    clc_grant_set_id(&a, "std/database-v1:query:SELECT");
    clc_grant_set_id(&b, "std/database-v1:query:SELECT");
    clc_grant_set_id(&c, "std/database-v1:query:SELECT");
    clc_grant_add_constraint(&a, "varwof/constraint-v1:network:cidr:[\"10.0.0.0/8\"]");
    clc_grant_add_constraint(&b, "varwof/constraint-v1:max_rows:100");
    clc_grant_add_constraint(&c, "varwof/constraint-v1:max_rows:100");
    const clc_grant_t chain[3] = {a, b, c};
    char **out = NULL;
    size_t nout = 0;
    CHECK(clc_constraint_union(chain, 3, &out, &nout, reason,
                               sizeof reason) == CLC_OK &&
              nout == 2,
          "union deduplicates and keeps count");
    CHECK(out != NULL && strcmp(out[0], "varwof/constraint-v1:max_rows:100") == 0 &&
              strcmp(out[1], "varwof/constraint-v1:network:cidr:[\"10.0.0.0/8\"]") == 0,
          "union is lexically sorted (max_rows < network)");
    for (size_t i = 0; i < nout; i++) {
        free(out[i]);
    }
    free(out);
    clc_grant_clear(&a);
    clc_grant_clear(&b);
    clc_grant_clear(&c);
}

static void test_intersect_reason(void) {
    char reason[512];
    clc_grant_t out;
    clc_grant_init(&out);
    int rc = clc_intersect(NULL, 0, &out, reason, sizeof reason);
    CHECK(rc == CLC_E_ABSENT_SOURCE && strcmp(reason, "absent_source") == 0,
          "zero-source intersect fails closed with a reason string");
    clc_grant_clear(&out);
}

static void test_resolve(void) {
    clc_decision_t *d = clc_decision_alloc();
    d->verdict = CLC_VERDICT_DENY;
    d->reason = strdup("max_rows");
    clc_resolution_t res = {
        "varwof/constraint-v1:max_rows:100", "satisfied"};
    clc_decision_t *got = clc_resolve(d, &res, 1, "2026-09-21T22:30:00Z");
    CHECK(got != NULL && got->verdict == CLC_VERDICT_DENY &&
              strcmp(got->reason, "max_rows") == 0,
          "terminal deny is never revived");
    clc_decision_free(got);
    clc_decision_free(d);
}

static void test_jcs(void) {
    char *out = NULL;
    size_t outlen = 0;
    cJSON *v = cJSON_Parse("{\"b\":2,\"a\":1}");
    CHECK(clc_jcs(v, &out, &outlen) == CLC_OK &&
              strcmp(out, "{\"a\":1,\"b\":2}") == 0,
          "JCS canonicalizes key order");
    free(out);
    cJSON_Delete(v);
}

static void test_authorize_json_text(void) {
    clc_grant_t g;
    clc_grant_init(&g);
    clc_grant_set_id(&g, "std/database-v1:query:SELECT");
    clc_grant_set_params(&g, cJSON_Parse("{\"limit\":100}"));
    clc_decision_t *d = clc_authorize_json_text(
        &g, 1, "std/database-v1:query:SELECT", "{\"limit\":100,\"limit\":150}");
    CHECK(d != NULL && d->verdict == CLC_VERDICT_DENY &&
              strstr(d->reason, "invalid_params_duplicate_key") != NULL,
          "raw duplicate key short-circuits to deny");
    clc_decision_free(d);
    clc_grant_clear(&g);

    /* §9 (clc-1.20) ordering: the absent-grant pre-check resolves before the
     * §6.2 text boundary and before the operation id. */
    clc_grant_t absent_grant;
    clc_grant_init(&absent_grant);
    d = clc_authorize_json_text(&absent_grant, 1, "bad:op",
                                "{\"limit\":100,\"limit\":150}");
    CHECK(d != NULL && d->verdict == CLC_VERDICT_DENY &&
              strcmp(d->reason, "capability_not_authorized") == 0,
          "absent grant pre-check precedes raw boundary and op id");
    clc_decision_free(d);
    clc_grant_clear(&absent_grant);

    clc_grant_init(&g);
    clc_grant_set_id(&g, "std/database-v1:query:SELECT");
    d = clc_authorize_json_text(&g, 1, "bad:op",
                                "{\"limit\":100,\"limit\":150}");
    CHECK(d != NULL && d->verdict == CLC_VERDICT_DENY &&
              strstr(d->reason, "invalid_params_duplicate_key") != NULL,
          "raw boundary precedes operation-id validation");
    clc_decision_free(d);
    clc_grant_clear(&g);
}

static int domain_covers_str(const char *domain, const char *parent,
                             const char *child, char *reason, size_t rn) {
    cJSON *p = cJSON_CreateString(parent);
    cJSON *c = cJSON_CreateString(child);
    int rc = clc_domain_covers(domain, p, c, reason, rn);
    cJSON_Delete(p);
    cJSON_Delete(c);
    return rc;
}

static void test_domains(void) {
    char reason[256];

    reason[0] = '\0';
    CHECK(domain_covers_str("decimal-string", "500", "500.00", reason,
                            sizeof reason) == CLC_OK,
          "decimal-string compares by value");
    CHECK(domain_covers_str("decimal-string", "100", "1e2", reason,
                            sizeof reason) == CLC_OK,
          "decimal-string accepts exponent form");
    CHECK(domain_covers_str("decimal-string", "100", "1e10001", reason,
                            sizeof reason) != CLC_OK,
          "decimal-string rejects exponent overflow");
    CHECK(domain_covers_str("decimal-string", "500", "3/2", reason,
                            sizeof reason) != CLC_OK &&
              strcmp(reason, "invalid_params_binding") == 0,
          "decimal-string rejects non-canonical literal");

    reason[0] = '\0';
    CHECK(domain_covers_str("subdomain", "example.com", "api.example.com",
                            reason, sizeof reason) == CLC_OK,
          "subdomain covers a child label");
    CHECK(domain_covers_str("subdomain", "example.com", "EXAMPLE.COM.",
                            reason, sizeof reason) == CLC_OK,
          "subdomain normalizes case and trailing dot");
    CHECK(domain_covers_str("subdomain", "example.com", "evil.com", reason,
                            sizeof reason) != CLC_OK &&
              strcmp(reason, "params_exceed_grant") == 0,
          "subdomain rejects a different name");
    CHECK(domain_covers_str("subdomain", "example.com", "a..example.com",
                            reason, sizeof reason) != CLC_OK &&
              strcmp(reason, "invalid_params_binding") == 0,
          "subdomain rejects an empty label");

    reason[0] = '\0';
    CHECK(domain_covers_str("path-prefix", "/a", "/a/b", reason,
                            sizeof reason) == CLC_OK,
          "path-prefix covers a child path");
    CHECK(domain_covers_str("path-prefix", "/a/", "/a/b", reason,
                            sizeof reason) != CLC_OK &&
              strcmp(reason, "invalid_params_binding") == 0,
          "path-prefix refuses a non-clean parent");
    CHECK(domain_covers_str("path-prefix", "/a", "/ab", reason,
                            sizeof reason) != CLC_OK &&
              strcmp(reason, "params_exceed_grant") == 0,
          "path-prefix requires a component boundary");
    CHECK(domain_covers_str("path-prefix", "/a", "/a//b", reason,
                            sizeof reason) != CLC_OK &&
              strcmp(reason, "invalid_params_binding") == 0,
          "path-prefix rejects a non-clean path");

    cJSON *params = cJSON_Parse("{\"n\":{\"value\":1.5,\"unit\":\"s\",\"scale\":3}}");
    clc_domain_entry_t quantity_entry = {"n", {"quantity", "s"}};
    clc_domain_map_t quantity_map = {&quantity_entry, 1};
    CHECK(clc_normalize_for_domains(params, &quantity_map, reason,
                                    sizeof reason) == CLC_OK &&
              cJSON_GetObjectItemCaseSensitive(params, "n")->valuedouble == 0.0015,
          "quantity normalizes value by scale");
    cJSON_Delete(params);

    clc_grant_t g;
    clc_grant_init(&g);
    clc_grant_set_id(&g, "std/database-v1:query:SELECT");
    clc_grant_set_params(&g, cJSON_Parse("{\"host\":\"example.com\"}"));
    clc_operation_t op;
    clc_operation_init(&op);
    clc_operation_set_id(&op, "std/database-v1:query:SELECT");
    clc_operation_set_params(&op, cJSON_Parse("{\"host\":\"api.example.com\"}"));
    clc_domain_entry_t host_entry = {"host", {"subdomain", NULL}};
    clc_domain_map_t host_map = {&host_entry, 1};

    clc_decision_t *d = clc_authorize_set(&g, 1, &op);
    CHECK(d != NULL && d->verdict == CLC_VERDICT_DENY,
          "without domains a subdomain request is denied");
    clc_decision_free(d);

    d = clc_authorize_set_with_domains(&g, 1, &op, &host_map);
    CHECK(d != NULL && d->verdict == CLC_VERDICT_ALLOW,
          "with subdomain declaration the request is allowed");
    clc_decision_free(d);

    clc_grant_t child;
    clc_grant_init(&child);
    clc_grant_set_id(&child, "std/database-v1:query:SELECT");
    clc_grant_set_params(&child, cJSON_Parse("{\"host\":\"api.example.com\"}"));
    reason[0] = '\0';
    CHECK(clc_contains_with_domains(&g, &child, &host_map, &host_map, reason,
                                    sizeof reason) == CLC_OK,
          "contains-with-domains accepts a narrower subdomain");
    clc_grant_clear(&child);
    clc_operation_clear(&op);
    clc_grant_clear(&g);
}

int main(void) {
    test_revision();
    test_reason();
    test_capability_id();
    test_raw_params();
    test_entails();
    test_constraint();
    test_constraint_union();
    test_intersect_reason();
    test_resolve();
    test_jcs();
    test_authorize_json_text();
    test_domains();
    if (failures) {
        printf("clc_test: %d FAILURES\n", failures);
        return 1;
    }
    printf("clc_test: all tests passed\n");
    return 0;
}