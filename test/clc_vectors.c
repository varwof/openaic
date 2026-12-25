/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_vectors.c — CLC-v1 conformance vector runner for the C core
 * (byte-compatible with register/cmd/{vectors,resolve-vectors,
 * param-bounds-vectors,param-bounds-meet-vectors,constraint-union-vectors}-
 * run).
 *
 *   cc -o build/clc_vectors test/clc_vectors.c clc/clc.c clc/jcs.c \
 *        lib/cjson/cJSON.c -Iclc -Ilib/cjson -lm
 *
 * The five suites are read from ../capability/data/_vectors/clc-v1 by
 * default; each path is overridable via the per-suite environment
 * variables CLC_VECTORS / CLC_RESOLVE_VECTORS / CLC_PARAM_BOUNDS_VECTORS /
 * CLC_PARAM_BOUNDS_MEET_VECTORS / CLC_CONSTRAINT_UNION_VECTORS.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cJSON.h>

#include "clc.h"

/* ── small utilities ──────────────────────────────────────────────────── */

static cJSON *o(const cJSON *parent, const char *key) {
    return cJSON_GetObjectItemCaseSensitive(parent, key);
}

static const char *s(const cJSON *parent, const char *key) {
    cJSON *it = o(parent, key);
    return (it != NULL && cJSON_IsString(it)) ? it->valuestring : NULL;
}

static const char *def(const char *v, const char *fallback) {
    return v != NULL ? v : fallback;
}

static char *slurp(const char *path, long *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    char *buf = malloc((size_t)n + 1);
    if (buf == NULL || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    buf[n] = '\0';
    if (out_len != NULL) {
        *out_len = n;
    }
    return buf;
}

static char *json_dump(const cJSON *v) {
    char *out = cJSON_PrintUnformatted(v);
    return out != NULL ? out : strdup("<err>");
}

/* Deep equality mirroring Go reflect.DeepEqual on JSON values: numbers by
 * double value, objects by key-set, arrays in order, NULL is distinct from
 * an empty object (Go: nil map marshals as null, {} as {}). */
static int json_equal(const cJSON *a, const cJSON *b) {
    if (a == NULL || b == NULL) {
        return a == b;
    }
    if (a->type != b->type) {
        return 0;
    }
    switch (a->type & 0xff) {
    case cJSON_NULL:
        return 1;
    case cJSON_False:
    case cJSON_True:
        return 1;
    case cJSON_Number:
        return a->valuedouble == b->valuedouble;
    case cJSON_String:
        return strcmp(a->valuestring, b->valuestring) == 0;
    case cJSON_Array:
        for (const cJSON *pa = a->child, *pb = b->child; pa || pb;
             pa = pa ? pa->next : NULL, pb = pb ? pb->next : NULL) {
            if (!pa || !pb || !json_equal(pa, pb)) {
                return 0;
            }
        }
        return 1;
    case cJSON_Object:;
        const cJSON *ia = a->child;
        while (ia != NULL) {
            if (!json_equal(ia, o(b, ia->string))) {
                return 0;
            }
            ia = ia->next;
        }
        return 1;
    default:
        return 0;
    }
}

static const char *canonical(const char *reason, char *out, size_t outn) {
    clc_canonical_reason(def(reason, ""), out, outn);
    return out;
}

/* ── owned string list ────────────────────────────────────────────────── */

struct sl {
    char **items;
    size_t n;
};

static void sl_init(struct sl *l) {
    l->items = NULL;
    l->n = 0;
}

static void sl_from_json(struct sl *l, const cJSON *arr) {
    sl_init(l);
    if (arr == NULL || !cJSON_IsArray(arr)) {
        return;
    }
    size_t n = 0;
    for (const cJSON *it = arr->child; it != NULL; it = it->next) {
        n++;
    }
    l->items = calloc(n, sizeof(char *));
    l->n = n;
    size_t i = 0;
    for (const cJSON *it = arr->child; it != NULL; it = it->next, i++) {
        l->items[i] = strdup(def(it->valuestring, ""));
    }
}

static void sl_from_owned(struct sl *l, char **items, size_t n) {
    l->items = items;
    l->n = n;
}

static int sl_cmp(const void *a, const void *b) {
    const char *const *pa = a;
    const char *const *pb = b;
    return strcmp(*pa, *pb);
}

static void sl_sort(struct sl *l) {
    if (l->n > 1) {
        qsort(l->items, l->n, sizeof(char *), sl_cmp);
    }
}

static void sl_free(struct sl *l) {
    for (size_t i = 0; i < l->n; i++) {
        free(l->items[i]);
    }
    free(l->items);
    l->items = NULL;
    l->n = 0;
}

static int sl_eq(const struct sl *a, const struct sl *b) {
    if (a->n != b->n) {
        return 0;
    }
    for (size_t i = 0; i < a->n; i++) {
        if (strcmp(a->items[i], b->items[i]) != 0) {
            return 0;
        }
    }
    return 1;
}

/* ── grant / operation building (deep copies; caller clears) ──────────── */

static int grant_from_json(clc_grant_t *g, const cJSON *gobj) {
    clc_grant_init(g);
    const char *id = s(gobj, "id");
    if (id != NULL && clc_grant_set_id(g, id) != CLC_OK) {
        return -1;
    }
    cJSON *params = o(gobj, "params");
    if (params != NULL) {
        clc_grant_set_params(g, cJSON_Duplicate(params, 1));
    }
    cJSON *pb = o(gobj, "param_bounds");
    if (pb != NULL) {
        clc_grant_set_param_bounds(g, cJSON_Duplicate(pb, 1));
    }
    cJSON *cs = o(gobj, "constraints");
    if (cs != NULL && cJSON_IsArray(cs)) {
        for (const cJSON *it = cs->child; it != NULL; it = it->next) {
            if (clc_grant_add_constraint(g, def(it->valuestring, "")) !=
                CLC_OK) {
                return -1;
            }
        }
    }
    return 0;
}

static int op_from_json(clc_operation_t *op, const cJSON *oobj) {
    clc_operation_init(op);
    const char *id = s(oobj, "id");
    if (id != NULL && clc_operation_set_id(op, id) != CLC_OK) {
        return -1;
    }
    cJSON *params = o(oobj, "params");
    if (params != NULL) {
        clc_operation_set_params(op, cJSON_Duplicate(params, 1));
    }
    return 0;
}

static clc_verdict_t verdict_from_string(const char *v) {
    if (v == NULL) {
        return CLC_VERDICT_DENY;
    }
    if (strcmp(v, "allow") == 0) {
        return CLC_VERDICT_ALLOW;
    }
    if (strcmp(v, "allow_unresolved") == 0) {
        return CLC_VERDICT_ALLOW_UNRESOLVED;
    }
    return CLC_VERDICT_DENY;
}

static clc_decision_t *decision_from_json(const cJSON *dj) {
    clc_decision_t *d = clc_decision_alloc();
    if (d == NULL) {
        return NULL;
    }
    d->verdict = verdict_from_string(s(dj, "verdict"));
    const char *reason = s(dj, "reason");
    d->reason = strdup(def(reason, ""));
    struct sl ul;
    sl_from_json(&ul, o(dj, "unresolved"));
    d->unresolved = ul.items;
    d->nunresolved = ul.n;
    return d;
}

static int unresolved_asserted(const cJSON *expect) {
    return o(expect, "unresolved") != NULL;
}

/* ── suite 1: vectors.json ────────────────────────────────────────────── */

struct case_result {
    const char *id;
    const char *kind;
    const char *got;
    const char *expect;
    char reason_expect[96];
    char reason_got[96];
    char note[256];
    int pass;
};

static struct case_result run_vector(const cJSON *v) {
    struct case_result r;
    memset(&r, 0, sizeof r);
    r.id = def(s(v, "id"), "?");
    r.kind = def(s(v, "kind"), "?");
    const cJSON *expect = o(v, "expect");
    r.expect = def(s(expect, "verdict"), "?");
    canonical(def(s(expect, "reason"), ""), r.reason_expect,
              sizeof r.reason_expect);
    int verdict_ok = 0;
    char reason[512];

    /* Input-boundary pre-checks: revision (§12.1) then raw params (§6.2),
     * both short-circuit the whole evaluation when they fail. */
    if (strcmp(r.kind, "entail") == 0 || strcmp(r.kind, "decide") == 0) {
        const char *rev = s(v, "clc_revision");
        if (rev != NULL && *rev != '\0' && !clc_revision_compatible(rev)) {
            r.got = "deny";
            clc_canonical_reason(clc_reason_string(CLC_E_UNSUPPORTED_LANGUAGE_REVISION),
                                 r.reason_got, sizeof r.reason_got);
            r.pass = strcmp(r.got, r.expect) == 0 &&
                     strcmp(r.reason_got, r.reason_expect) == 0;
            return r;
        }
        const char *raw = s(v, "raw_params");
        if (raw != NULL && *raw != '\0') {
            int err = clc_validate_raw_params(raw, reason, sizeof reason);
            if (err != CLC_OK) {
                r.got = "deny";
                canonical(reason, r.reason_got, sizeof r.reason_got);
                r.pass = strcmp(r.got, r.expect) == 0 &&
                         strcmp(r.reason_got, r.reason_expect) == 0;
                return r;
            }
        }
    }

    if (strcmp(r.kind, "syntax") == 0) {
        const cJSON *request = o(v, "request");
        if (request == NULL) {
            r.got = "error";
            r.pass = 0;
            return r;
        }
        int rc = clc_validate_capability_id(def(s(request, "id"), ""));
        if (rc != CLC_OK) {
            r.got = "invalid";
            canonical(clc_reason_string(rc), r.reason_got,
                      sizeof r.reason_got);
        } else {
            r.got = "valid";
        }
        verdict_ok = strcmp(r.got, r.expect) == 0;
    } else if (strcmp(r.kind, "entail") == 0) {
        const cJSON *gobj = o(v, "grant"), *oobj = o(v, "request");
        if (gobj == NULL || oobj == NULL) {
            r.got = "error";
            r.pass = 0;
            return r;
        }
        clc_grant_t g;
        clc_operation_t op;
        if (grant_from_json(&g, gobj) != 0 || op_from_json(&op, oobj) != 0) {
            clc_grant_clear(&g);
            clc_operation_clear(&op);
            r.got = "error";
            r.pass = 0;
            return r;
        }
        int entails = clc_entails(&g, &op, reason, sizeof reason);
        if (entails) {
            r.got = "allow";
        } else {
            r.got = "deny";
            canonical(reason, r.reason_got, sizeof r.reason_got);
        }
        verdict_ok = strcmp(r.got, r.expect) == 0;
        clc_grant_clear(&g);
        clc_operation_clear(&op);
    } else if (strcmp(r.kind, "intersect") == 0) {
        clc_grant_t grants[64];
        size_t n = 0;
        const cJSON *gobj = o(v, "grant");
        if (gobj != NULL && cJSON_IsObject(gobj)) {
            grant_from_json(&grants[n], gobj);
            n++;
        }
        const cJSON *others = o(v, "others");
        if (others != NULL && cJSON_IsArray(others)) {
            for (const cJSON *it = others->child; it != NULL; it = it->next) {
                grant_from_json(&grants[n], it);
                n++;
            }
        }
        clc_grant_t merged;
        clc_grant_init(&merged);
        int rc = clc_intersect(grants, n, &merged, reason, sizeof reason);
        if (rc != CLC_OK) {
            r.got = "deny";
            canonical(reason, r.reason_got, sizeof r.reason_got);
        } else {
            r.got = "allow";
        }
        verdict_ok = strcmp(r.got, r.expect) == 0;
        if (rc == CLC_OK) {
            const cJSON *rp = o(expect, "result_params");
            if (rp != NULL && !json_equal(rp, merged.params)) {
                char *want = json_dump(rp);
                char *have = json_dump(merged.params);
                snprintf(r.note, sizeof r.note,
                         "result_params want=%s got=%s", want, have);
                free(want);
                free(have);
                verdict_ok = 0;
            }
            const cJSON *rcs = o(expect, "result_constraints");
            if (rcs != NULL && cJSON_IsArray(rcs)) {
                struct sl want, have;
                sl_from_json(&want, rcs);
                sl_sort(&want);
                sl_from_owned(&have, merged.constraints, merged.nconstraints);
                sl_sort(&have);
                if (!sl_eq(&want, &have)) {
                    snprintf(r.note, sizeof r.note,
                             "result_constraints mismatch");
                    verdict_ok = 0;
                }
                sl_free(&want);
            }
        }
        for (size_t i = 0; i < n; i++) {
            clc_grant_clear(&grants[i]);
        }
        clc_grant_clear(&merged);
    } else if (strcmp(r.kind, "decide") == 0) {
        clc_grant_t grant;
        clc_grant_init(&grant);
        const cJSON *gobj = o(v, "grant");
        if (gobj != NULL && cJSON_IsObject(gobj)) {
            grant_from_json(&grant, gobj);
        }
        clc_operation_t op;
        clc_operation_init(&op);
        const cJSON *oobj = o(v, "request");
        if (oobj != NULL) {
            op_from_json(&op, oobj);
        }
        clc_decision_t *d = NULL;
        if (cJSON_IsTrue(o(v, "multi"))) {
            clc_grant_t grants[64];
            size_t n = 0;
            clc_grant_init(&grants[n]); /* grant absent => zeroed Grant{} */
            if (cJSON_IsObject(gobj)) {
                grant_from_json(&grants[n], gobj);
            }
            n++;
            const cJSON *others = o(v, "others");
            if (others != NULL && cJSON_IsArray(others)) {
                for (const cJSON *it = others->child; it != NULL;
                     it = it->next) {
                    grant_from_json(&grants[n], it);
                    n++;
                }
            }
            d = clc_authorize_set(grants, n, &op);
            for (size_t i = 0; i < n; i++) {
                clc_grant_clear(&grants[i]);
            }
        } else {
            const cJSON *others = o(v, "others");
            int has_others = others != NULL && cJSON_IsArray(others) &&
                             others->child != NULL;
            if (has_others) {
                clc_grant_t grants[64];
                size_t n = 0;
                if (cJSON_IsObject(gobj)) {
                    grant_from_json(&grants[n], gobj);
                    n++;
                }
                for (const cJSON *it = others->child; it != NULL;
                     it = it->next) {
                    grant_from_json(&grants[n], it);
                    n++;
                }
                clc_grant_t merged;
                clc_grant_init(&merged);
                int rc = clc_intersect(grants, n, &merged, reason,
                                       sizeof reason);
                for (size_t i = 0; i < n; i++) {
                    clc_grant_clear(&grants[i]);
                }
                if (rc != CLC_OK) {
                    r.got = "deny";
                    canonical(reason, r.reason_got, sizeof r.reason_got);
                    verdict_ok = strcmp(r.got, r.expect) == 0;
                    clc_grant_clear(&merged);
                    return r;
                }
                clc_grant_clear(&grant);
                grant = merged;
            }
            d = clc_authorize(&grant, &op);
        }
        if (d != NULL) {
            r.got = clc_verdict_string(d->verdict);
            canonical(d->reason == NULL ? "" : d->reason, r.reason_got,
                      sizeof r.reason_got);
            verdict_ok = strcmp(r.got, r.expect) == 0;
            if (unresolved_asserted(expect)) {
                struct sl want, have;
                sl_from_json(&want, o(expect, "unresolved"));
                sl_sort(&want);
                sl_from_owned(&have, d->unresolved, d->nunresolved);
                sl_sort(&have);
                if (!sl_eq(&want, &have)) {
                    snprintf(r.note, sizeof r.note,
                             "unresolved want=%zu got=%zu", want.n, have.n);
                    verdict_ok = 0;
                }
                sl_free(&want);
            }
            clc_decision_free(d);
        } else {
            r.got = "error";
            verdict_ok = 0;
        }
        clc_grant_clear(&grant);
        clc_operation_clear(&op);
    } else {
        r.got = "error";
        r.pass = 0;
        return r;
    }

    r.pass = verdict_ok && strcmp(r.reason_got, r.reason_expect) == 0;
    return r;
}

static int run_vectors(const char *path) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        fprintf(stderr, "clc_vectors: cannot parse %s\n", path);
        return -1;
    }
    int pass = 0, fail = 0, reason_fail = 0;
    const cJSON *v;
    for (v = root->child; v != NULL; v = v->next) {
        struct case_result r = run_vector(v);
        if (!r.pass) {
            fail++;
            if (strcmp(r.reason_got, r.reason_expect) != 0) {
                reason_fail++;
            }
        } else {
            pass++;
        }
        printf("%-14s %-10s %-8s %-8s exp=%-23s got=%-23s %s %s\n", r.id,
               r.kind, r.got, r.expect, r.reason_expect[0] ? r.reason_expect : "-",
               r.reason_got[0] ? r.reason_got : "-", r.note,
               r.pass ? "PASS" : "FAIL");
    }
    cJSON_Delete(root);
    printf("vectors: Total %d | Pass %d | Fail %d | Reason-fail %d\n", pass + fail,
           pass, fail, reason_fail);
    return fail;
}

/* ── suite 2: resolve-vectors.json ────────────────────────────────────── */

static int run_resolve(const char *path) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        fprintf(stderr, "clc_vectors: cannot parse %s\n", path);
        return -1;
    }
    int pass = 0, fail = 0;
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const cJSON *expect = o(v, "expect");
        char exp_reason[96], got_reason[96];
        canonical(def(s(expect, "reason"), ""), exp_reason, sizeof exp_reason);

        clc_decision_t *d = decision_from_json(o(v, "decision"));
        const cJSON *resarr = o(v, "resolutions");
        size_t nr = 0;
        if (resarr != NULL && cJSON_IsArray(resarr)) {
            for (const cJSON *it = resarr->child; it != NULL; it = it->next) {
                nr++;
            }
        }
        clc_resolution_t *res = calloc(nr ? nr : 1, sizeof *res);
        size_t i = 0;
        for (const cJSON *it = resarr != NULL ? resarr->child : NULL;
             it != NULL; it = it->next, i++) {
            res[i].constraint = def(s(it, "constraint"), "");
            res[i].status = def(s(it, "status"), "");
        }
        const char *now = s(v, "now");

        clc_decision_t *got = NULL;
        if (d != NULL) {
            got = clc_resolve(d, res, nr, now);
        }
        const char *got_verdict = got != NULL ? clc_verdict_string(got->verdict)
                                              : "error";
        canonical(got != NULL && got->reason ? got->reason : "", got_reason,
                  sizeof got_reason);
        int ok = strcmp(got_verdict, def(s(expect, "verdict"), "?")) == 0 &&
                 strcmp(got_reason, exp_reason) == 0;
        if (ok && unresolved_asserted(expect)) {
            struct sl want, have;
            sl_from_json(&want, o(expect, "unresolved"));
            sl_from_owned(&have, got != NULL ? got->unresolved : NULL,
                          got != NULL ? got->nunresolved : 0);
            ok = sl_eq(&want, &have);
            sl_free(&want);
        }
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        printf("%-14s %-12s exp=%-22s got=%-22s %s\n", id, got_verdict,
               exp_reason[0] ? exp_reason : "-",
               got_reason[0] ? got_reason : "-", ok ? "PASS" : "FAIL");
        free(res);
        clc_decision_free(d);
        clc_decision_free(got);
    }
    cJSON_Delete(root);
    printf("resolve: Total %d | Pass %d | Fail %d\n", pass + fail, pass, fail);
    return fail;
}

/* ── suite 3: param-bounds-vectors.json ───────────────────────────────── */

static int run_param_bounds(const char *path) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        fprintf(stderr, "clc_vectors: cannot parse %s\n", path);
        return -1;
    }
    int pass = 0, fail = 0;
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const char *kind = def(s(v, "kind"), "?");
        const cJSON *expect = o(v, "expect");
        char exp_reason[96], got_reason[96];
        canonical(def(s(expect, "reason"), ""), exp_reason, sizeof exp_reason);

        clc_grant_t g;
        clc_operation_t op;
        grant_from_json(&g, o(v, "grant"));
        op_from_json(&op, o(v, "request"));

        const char *got;
        char reason[512];
        reason[0] = '\0';
        if (strcmp(kind, "param-defaults") == 0) {
            clc_operation_t out;
            clc_operation_init(&out);
            int rc = clc_materialize_defaults(&g, &op, o(v, "scheme_defaults"),
                                              &out);
            if (rc == CLC_OK) {
                got = clc_entails(&g, &out, reason, sizeof reason) ? "allow"
                                                                   : "deny";
            } else {
                got = "deny";
            }
            clc_operation_clear(&out);
        } else {
            got = clc_entails(&g, &op, reason, sizeof reason) ? "allow" : "deny";
        }
        if (strcmp(got, "allow") == 0) {
            got_reason[0] = '\0';
        } else {
            canonical(reason, got_reason, sizeof got_reason);
        }
        int ok = strcmp(got, def(s(expect, "verdict"), "?")) == 0 &&
                 strcmp(got_reason, exp_reason) == 0;
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        printf("%-12s %-14s %-6s exp=%-22s got=%-22s %s\n", id, kind, got,
               exp_reason[0] ? exp_reason : "-",
               got_reason[0] ? got_reason : "-", ok ? "PASS" : "FAIL");
        clc_grant_clear(&g);
        clc_operation_clear(&op);
    }
    cJSON_Delete(root);
    printf("param-bounds: Total %d | Pass %d | Fail %d\n", pass + fail, pass,
           fail);
    return fail;
}

/* ── suite 4: param-bounds-meet-vectors.json ──────────────────────────── */

static int run_param_bounds_meet(const char *path) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        fprintf(stderr, "clc_vectors: cannot parse %s\n", path);
        return -1;
    }
    int pass = 0, fail = 0;
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const cJSON *expect = o(v, "expect");
        clc_grant_t sources[64];
        size_t n = 0;
        const cJSON *src = o(v, "sources");
        if (src != NULL && cJSON_IsArray(src)) {
            for (const cJSON *it = src->child; it != NULL; it = it->next) {
                grant_from_json(&sources[n], it);
                n++;
            }
        }
        clc_grant_t out;
        clc_grant_init(&out);
        char reason[512];
        reason[0] = '\0';
        int rc = clc_intersect(sources, n, &out, reason, sizeof reason);
        int ok = 1;
        char detail[256] = "";
        const cJSON *want_reason = o(expect, "reason");
        if (want_reason != NULL) {
            char exp_reason[96], got_reason[96];
            canonical(def(s(expect, "reason"), ""), exp_reason,
                      sizeof exp_reason);
            canonical(rc != CLC_OK ? reason : "", got_reason,
                      sizeof got_reason);
            ok = rc != CLC_OK && strcmp(got_reason, exp_reason) == 0;
        } else {
            if (rc != CLC_OK) {
                snprintf(detail, sizeof detail, "unexpected error %s",
                         def(reason, "?"));
                ok = 0;
            } else {
                const cJSON *wpb = o(expect, "param_bounds");
                if (wpb != NULL) {
                    if (!json_equal(wpb, out.param_bounds)) {
                        char *want = json_dump(wpb);
                        char *have = json_dump(out.param_bounds);
                        snprintf(detail, sizeof detail,
                                 "param_bounds want=%s got=%s", want, have);
                        free(want);
                        free(have);
                        ok = 0;
                    }
                } else if (out.param_bounds != NULL &&
                           out.param_bounds->child != NULL) {
                    snprintf(detail, sizeof detail, "unexpected param_bounds");
                    ok = 0;
                }
                const cJSON *wp = o(expect, "params");
                if (wp != NULL) {
                    if (!json_equal(wp, out.params)) {
                        char *want = json_dump(wp);
                        char *have = json_dump(out.params);
                        snprintf(detail, sizeof detail, "params want=%s got=%s",
                                 want, have);
                        free(want);
                        free(have);
                        ok = 0;
                    }
                } else if (out.params != NULL && out.params->child != NULL) {
                    snprintf(detail, sizeof detail, "unexpected params");
                    ok = 0;
                }
            }
        }
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        printf("%-12s %s %s\n", id, ok ? "PASS" : "FAIL", detail);
        for (size_t i = 0; i < n; i++) {
            clc_grant_clear(&sources[i]);
        }
        clc_grant_clear(&out);
    }
    cJSON_Delete(root);
    printf("param-bounds-meet: Total %d | Pass %d | Fail %d\n", pass + fail,
           pass, fail);
    return fail;
}

/* ── suite 5: constraint-union-vectors.json ───────────────────────────── */

static int run_constraint_union(const char *path) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        fprintf(stderr, "clc_vectors: cannot parse %s\n", path);
        return -1;
    }
    int pass = 0, fail = 0;
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const cJSON *expect = o(v, "expect");
        const char *want_reason = s(expect, "reason");
        clc_grant_t chain[64];
        size_t n = 0;
        const cJSON *ch = o(v, "chain");
        if (ch != NULL && cJSON_IsArray(ch)) {
            for (const cJSON *it = ch->child; it != NULL; it = it->next) {
                grant_from_json(&chain[n], it);
                n++;
            }
        }
        char reason[512];
        reason[0] = '\0';
        char **out = NULL;
        size_t nout = 0;
        int rc = clc_constraint_union(chain, n, &out, &nout, reason,
                                      sizeof reason);
        int ok = 1;
        char detail[256] = "";
        if (want_reason != NULL && *want_reason != '\0') {
            char exp_reason[96], got_reason[96];
            canonical(def(want_reason, ""), exp_reason, sizeof exp_reason);
            canonical(rc != CLC_OK ? reason : "", got_reason,
                      sizeof got_reason);
            ok = rc != CLC_OK && strcmp(got_reason, exp_reason) == 0;
            if (!ok) {
                snprintf(detail, sizeof detail, "got err=%s want "
                         "reason=%s", rc != CLC_OK ? def(reason, "?") : "(nil)",
                         exp_reason);
            }
        } else {
            if (rc != CLC_OK) {
                snprintf(detail, sizeof detail, "unexpected error %s",
                         def(reason, "?"));
                ok = 0;
            } else {
                struct sl want, have;
                sl_from_json(&want, o(expect, "union"));
                sl_from_owned(&have, out, nout);
                ok = sl_eq(&want, &have);
                sl_free(&want);
                if (!ok) {
                    snprintf(detail, sizeof detail, "union mismatch");
                }
            }
        }
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        printf("%-12s %s %s\n", id, ok ? "PASS" : "FAIL", detail);
        for (size_t i = 0; i < n; i++) {
            clc_grant_clear(&chain[i]);
        }
        for (size_t i = 0; i < nout; i++) {
            free(out[i]);
        }
        free(out);
    }
    cJSON_Delete(root);
    printf("constraint-union: Total %d | Pass %d | Fail %d\n", pass + fail,
           pass, fail);
    return fail;
}

/* ── entry point ──────────────────────────────────────────────────────── */

static const char *env_or(const char *name, const char *defv) {
    const char *e = getenv(name);
    return (e != NULL && *e != '\0') ? e : defv;
}

int main(void) {
    const char *base = "../capability/data/_vectors/clc-v1/";
    char path[512];
    int total_fail = 0;

    snprintf(path, sizeof path, "%svectors.json", base);
    int f = run_vectors(env_or("CLC_VECTORS", path));
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    snprintf(path, sizeof path, "%sresolve-vectors.json", base);
    f = run_resolve(env_or("CLC_RESOLVE_VECTORS", path));
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    snprintf(path, sizeof path, "%sparam-bounds-vectors.json", base);
    f = run_param_bounds(env_or("CLC_PARAM_BOUNDS_VECTORS", path));
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    snprintf(path, sizeof path, "%sparam-bounds-meet-vectors.json", base);
    f = run_param_bounds_meet(env_or("CLC_PARAM_BOUNDS_MEET_VECTORS", path));
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    snprintf(path, sizeof path, "%sconstraint-union-vectors.json", base);
    f = run_constraint_union(env_or("CLC_CONSTRAINT_UNION_VECTORS", path));
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    printf(total_fail ? "SUITE FAILURES\n" : "ALL SUITES PASS\n");
    return total_fail ? 1 : 0;
}