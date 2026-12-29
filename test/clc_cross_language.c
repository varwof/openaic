/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * C consumer for the Go reference implementation's CLC-1.20 differential
 * corpus (test/cross_language/clc-differential-fuzz.json).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cJSON.h>
#include "clc.h"

static const cJSON *o(const cJSON *parent, const char *key) {
    return parent != NULL ? cJSON_GetObjectItemCaseSensitive(parent, key) : NULL;
}

static const char *s(const cJSON *parent, const char *key) {
    const cJSON *it = o(parent, key);
    return (it != NULL && cJSON_IsString(it)) ? it->valuestring : NULL;
}

static const char *def(const char *v, const char *fallback) {
    return v != NULL ? v : fallback;
}

static void canonical(const char *reason, char out[512]) {
    clc_canonical_reason(def(reason, ""), out, 512);
}

static char *slurp(const char *path, long *len) {
    FILE *f = fopen(path, "rb");
    char *buf;
    if (f == NULL) return NULL;
    fseek(f, 0, SEEK_END);
    *len = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = malloc((size_t)*len + 1);
    if (buf == NULL || fread(buf, 1, (size_t)*len, f) != (size_t)*len) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    buf[*len] = '\0';
    return buf;
}

static int grant_from_json(clc_grant_t *g, const cJSON *gobj) {
    const char *id;
    const cJSON *params, *pb, *cs;
    clc_grant_init(g);
    id = s(gobj, "id");
    if (id != NULL && clc_grant_set_id(g, id) != CLC_OK) return -1;
    params = o(gobj, "params");
    if (params != NULL) clc_grant_set_params(g, cJSON_Duplicate(params, 1));
    pb = o(gobj, "param_bounds");
    if (pb != NULL) clc_grant_set_param_bounds(g, cJSON_Duplicate(pb, 1));
    cs = o(gobj, "constraints");
    if (cs != NULL && cJSON_IsArray(cs)) {
        for (const cJSON *it = cs->child; it != NULL; it = it->next) {
            if (clc_grant_add_constraint(g, def(it->valuestring, "")) != CLC_OK)
                return -1;
        }
    }
    return 0;
}

static int op_from_json(clc_operation_t *op, const cJSON *oobj) {
    const char *id;
    const cJSON *params;
    clc_operation_init(op);
    if (oobj == NULL) return 0;
    id = s(oobj, "id");
    if (id != NULL && clc_operation_set_id(op, id) != CLC_OK) return -1;
    params = o(oobj, "params");
    if (params != NULL) clc_operation_set_params(op, cJSON_Duplicate(params, 1));
    return 0;
}

static int verdict_matches(clc_verdict_t v, const char *want) {
    if (want == NULL) return 0;
    if (strcmp(want, "allow") == 0) return v == CLC_VERDICT_ALLOW;
    if (strcmp(want, "allow_unresolved") == 0) return v == CLC_VERDICT_ALLOW_UNRESOLVED;
    if (strcmp(want, "deny") == 0) return v == CLC_VERDICT_DENY;
    return 0;
}

static int unresolved_matches(const clc_decision_t *d, const cJSON *want) {
    size_t n = 0, i = 0;
    const cJSON *it;
    if (want == NULL) return 1;
    if (!cJSON_IsArray(want) || d == NULL) return 0;
    for (it = want->child; it != NULL; it = it->next) n++;
    if (n != d->nunresolved) return 0;
    for (it = want->child; it != NULL; it = it->next, i++) {
        if (d->unresolved[i] == NULL
            || strcmp(d->unresolved[i], def(it->valuestring, "")) != 0)
            return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1]
        : "test/cross_language/clc-differential-fuzz.json";
    long len = 0;
    char *raw = slurp(path, &len);
    cJSON *root;
    const cJSON *cases;
    int count = 0, failures = 0;

    if (raw == NULL) {
        fprintf(stderr, "FAIL: cannot read %s\n", path);
        return 1;
    }
    root = cJSON_ParseWithLength(raw, (size_t)len);
    free(raw);
    if (root == NULL) {
        fprintf(stderr, "FAIL: invalid JSON\n");
        return 1;
    }
    if (strcmp(def(s(root, "revision"), ""), "CLC-1.20") != 0
        || strcmp(def(s(root, "producer"), ""), "go-register-semantics") != 0) {
        fprintf(stderr, "FAIL: unexpected corpus revision/producer\n");
        cJSON_Delete(root);
        return 1;
    }
    cases = o(root, "cases");
    if (!cJSON_IsArray(cases)) {
        fprintf(stderr, "FAIL: missing cases\n");
        cJSON_Delete(root);
        return 1;
    }
    for (const cJSON *c = cases->child; c != NULL; c = c->next, count++) {
        const char *kind = s(c, "kind");
        const cJSON *expect = o(c, "expect");
        char got_reason[512] = "";
        char want_reason[512] = "";
        int ok = 1;

        if (kind != NULL && strcmp(kind, "authorize_json") == 0) {
            const cJSON *garr = o(c, "grants");
            clc_grant_t grants[32];
            size_t n = 0;
            if (garr != NULL && cJSON_IsArray(garr)) {
                for (const cJSON *it = garr->child; it != NULL && n < 32;
                     it = it->next)
                    if (grant_from_json(&grants[n], it) == 0) n++;
            }
            clc_decision_t *d = clc_authorize_json_text(
                grants, n, s(c, "op_id"), s(c, "raw_params"));
            if (d == NULL
                || !verdict_matches(d->verdict, s(expect, "verdict"))) ok = 0;
            if (d != NULL) canonical(d->reason, got_reason);
            canonical(s(expect, "reason"), want_reason);
            if (strcmp(got_reason, want_reason) != 0) ok = 0;
            if (o(expect, "unresolved") != NULL
                && !unresolved_matches(d, o(expect, "unresolved"))) ok = 0;
            clc_decision_free(d);
            for (size_t i = 0; i < n; i++) clc_grant_clear(&grants[i]);
        } else if (kind != NULL && strcmp(kind, "entails") == 0) {
            clc_grant_t g;
            clc_operation_t op;
            char raw_reason[512] = "";
            int r;
            grant_from_json(&g, o(c, "grant"));
            op_from_json(&op, o(c, "op"));
            r = clc_entails(&g, &op, raw_reason, sizeof(raw_reason));
            canonical(raw_reason, got_reason);
            canonical(s(expect, "reason"), want_reason);
            if (r != (cJSON_IsTrue(o(expect, "entails")) ? 1 : 0)
                || strcmp(got_reason, want_reason) != 0)
                ok = 0;
            clc_operation_clear(&op);
            clc_grant_clear(&g);
        } else if (kind != NULL && strcmp(kind, "contains") == 0) {
            clc_grant_t parent, child;
            char raw_reason[512] = "";
            int r;
            grant_from_json(&parent, o(c, "parent"));
            grant_from_json(&child, o(c, "child"));
            r = clc_contains(&parent, &child, raw_reason, sizeof(raw_reason));
            canonical(raw_reason, got_reason);
            canonical(s(expect, "reason"), want_reason);
            if ((r == CLC_OK) != cJSON_IsTrue(o(expect, "contains"))
                || strcmp(got_reason, want_reason) != 0)
                ok = 0;
            clc_grant_clear(&child);
            clc_grant_clear(&parent);
        } else {
            fprintf(stderr, "FAIL: unknown case kind %s\n", kind ?: "(null)");
            ok = 0;
        }
        if (!ok) {
            fprintf(stderr, "FAIL: case %d (%s) reason want=%s got=%s\n",
                    count, kind ?: "?", want_reason, got_reason);
            failures++;
        }
    }
    if (count != 200) {
        fprintf(stderr, "FAIL: expected 200 cases, got %d\n", count);
        failures++;
    }
    cJSON_Delete(root);
    printf("%s: %d failure(s), %d cases\n",
           failures == 0 ? "PASS" : "FAIL", failures, count);
    return failures == 0 ? 0 : 1;
}
