/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_property_vectors.c — the two property corpora, checked in C:
 *
 *   clc-v1/property-cases.json            Intersect: P11 "composition narrows
 *                                        only" + order independence
 *   clc-d/containment-property-cases.json CLC-D forward closure: Contains
 *                                        never raises, and
 *                                        Contains(P,C) ∧ Entails(C,o)
 *                                        ⇒ Entails(P,o) for every probe o;
 *                                        mutual containment implies the same
 *                                        semantic class.
 *
 * Overridable with CLC_PROPERTY_CASES / CLC_D_CONTAINMENT_PROPERTY.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cJSON.h>

#include "clc.h"

static const cJSON *o(const cJSON *parent, const char *key) {
    return cJSON_GetObjectItemCaseSensitive(parent, key);
}

static const char *s(const cJSON *parent, const char *key) {
    const cJSON *it = o(parent, key);
    return (it != NULL && cJSON_IsString(it)) ? it->valuestring : NULL;
}

static const char *def(const char *v, const char *fallback) {
    return v != NULL ? v : fallback;
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)n + 1);
    if (buf == NULL || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    buf[n] = '\0';
    return buf;
}

static const char *env_or(const char *name, const char *defv) {
    const char *e = getenv(name);
    return (e != NULL && *e != '\0') ? e : defv;
}

static int json_equal(const cJSON *a, const cJSON *b) {
    if (a == NULL || b == NULL) {
        return a == b;
    }
    if (a->type != b->type) {
        return 0;
    }
    switch (a->type & 0xff) {
    case cJSON_NULL:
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

static int grant_from_json(clc_grant_t *g, const cJSON *gobj) {
    clc_grant_init(g);
    const char *id = s(gobj, "id");
    if (id != NULL && clc_grant_set_id(g, id) != CLC_OK) {
        return -1;
    }
    const cJSON *params = o(gobj, "params");
    if (params != NULL) {
        clc_grant_set_params(g, cJSON_Duplicate(params, 1));
    }
    const cJSON *pb = o(gobj, "param_bounds");
    if (pb != NULL) {
        clc_grant_set_param_bounds(g, cJSON_Duplicate(pb, 1));
    }
    const cJSON *cs = o(gobj, "constraints");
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
    const cJSON *params = o(oobj, "params");
    if (params != NULL) {
        clc_operation_set_params(op, cJSON_Duplicate(params, 1));
    }
    return 0;
}

static int grant_equal(const clc_grant_t *a, const clc_grant_t *b) {
    if (strcmp(def(a->id, ""), def(b->id, "")) != 0 ||
        !json_equal(a->params, b->params) ||
        !json_equal(a->param_bounds, b->param_bounds) ||
        a->nconstraints != b->nconstraints) {
        return 0;
    }
    for (size_t i = 0; i < a->nconstraints; i++) {
        int found = 0;
        for (size_t j = 0; j < b->nconstraints; j++) {
            if (strcmp(a->constraints[i], b->constraints[j]) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }
    return 1;
}


/* Composition coverage §7 rule 2, as in register's property test: the source's
 * identifier covers the merged one, and for every key the SOURCE declares the
 * merged bound is within the source's bound.  Keys the source does not declare
 * are ignored (they were authorized by another source). */
static int covered_by_source(const clc_grant_t *merged, const clc_grant_t *src,
                             char *note, size_t nn) {
    char reason[256];
    reason[0] = '\0';
    clc_grant_t g;
    clc_grant_init(&g);
    clc_grant_set_id(&g, src->id);
    clc_operation_t op;
    clc_operation_init(&op);
    clc_operation_set_id(&op, merged->id);
    int covered = clc_entails(&g, &op, reason, sizeof reason);
    clc_grant_clear(&g);
    clc_operation_clear(&op);
    if (!covered) {
        snprintf(note, nn, "merged id not covered by source: %s", def(reason, ""));
        return 0;
    }
    if (src->params == NULL) {
        return 1;
    }
    for (const cJSON *kv = src->params->child; kv != NULL; kv = kv->next) {
        const cJSON *mv = merged->params != NULL
                              ? cJSON_GetObjectItemCaseSensitive(merged->params,
                                                                kv->string)
                              : NULL;
        if (mv == NULL) {
            snprintf(note, nn, "merged grant lost declared key %s", kv->string);
            return 0;
        }
        clc_grant_t g2;
        clc_grant_init(&g2);
        clc_grant_set_id(&g2, merged->id);
        cJSON *gp = cJSON_CreateObject();
        cJSON_AddItemToObject(gp, kv->string, cJSON_Duplicate(kv, 1));
        clc_grant_set_params(&g2, gp);
        clc_operation_t o2;
        clc_operation_init(&o2);
        clc_operation_set_id(&o2, merged->id);
        cJSON *opp = cJSON_CreateObject();
        cJSON_AddItemToObject(opp, kv->string, cJSON_Duplicate(mv, 1));
        clc_operation_set_params(&o2, opp);
        covered = clc_entails(&g2, &o2, reason, sizeof reason);
        clc_grant_clear(&g2);
        clc_operation_clear(&o2);
        if (!covered) {
            snprintf(note, nn, "merged bound for %s is not within the source: %s",
                     kv->string, def(reason, ""));
            return 0;
        }
    }
    return 1;
}

/* ── suite 1: intersection property ──────────────────────────────────── */

static int run_intersection_property(const char *path) {
    char *data = slurp(path);
    if (data == NULL) {
        fprintf(stderr, "clc_property_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        return -1;
    }
    const cJSON *cases = o(root, "cases");
    int pass = 0, fail = 0;
    for (const cJSON *v = cases != NULL ? cases->child : NULL; v != NULL;
         v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const cJSON *sj = o(v, "sources");
        clc_grant_t sources[64];
        size_t n = 0;
        for (const cJSON *it = sj != NULL ? sj->child : NULL; it != NULL;
             it = it->next) {
            grant_from_json(&sources[n], it);
            n++;
        }
        clc_grant_t out;
        clc_grant_init(&out);
        char reason[512];
        reason[0] = '\0';
        int rc = clc_intersect(sources, n, &out, reason, sizeof reason);
        char note[1024] = "";
        int ok = 1;
        if (rc == CLC_OK) {
            for (size_t i = 0; i < n && ok; i++) {
                ok = covered_by_source(&out, &sources[i], note,
                                       sizeof note);
                if (ok) {
                    for (size_t k = 0; k < sources[i].nconstraints; k++) {
                        int kept = 0;
                        for (size_t m = 0; m < out.nconstraints; m++) {
                            if (strcmp(sources[i].constraints[k],
                                       out.constraints[m]) == 0) {
                                kept = 1;
                                break;
                            }
                        }
                        if (!kept) {
                            snprintf(note, sizeof note,
                                     "merged result dropped constraint from source %zu",
                                     i);
                            ok = 0;
                            break;
                        }
                    }
                }
            }
            /* The effective grant is the only one a verifier evaluates: an
             * operation carrying a key no source declared must be denied. */
            if (ok && out.id != NULL && out.params != NULL &&
                out.params->child != NULL) {
                clc_operation_t probe;
                clc_operation_init(&probe);
                clc_operation_set_id(&probe, out.id);
                cJSON *pp = cJSON_Duplicate(out.params, 1);
                cJSON_AddStringToObject(pp, "clc_undeclared_probe", "x");
                clc_operation_set_params(&probe, pp);
                clc_decision_t *d = clc_authorize(&out, &probe);
                char code[96];
                clc_canonical_reason(d != NULL && d->reason != NULL ? d->reason
                                                                   : "",
                                     code, sizeof code);
                if (d == NULL || d->verdict != CLC_VERDICT_DENY ||
                    strcmp(code, "undeclared_param") != 0) {
                    snprintf(note, sizeof note,
                             "undeclared probe resolved to %s, want undeclared_param",
                             code[0] ? code : "(allow)");
                    ok = 0;
                }
                clc_decision_free(d);
                clc_operation_clear(&probe);
            }
            clc_grant_t reversed[64];
            for (size_t i = 0; i < n; i++) {
                reversed[i] = sources[n - 1 - i];
            }
            clc_grant_t out2;
            clc_grant_init(&out2);
            char r2[512];
            r2[0] = '\0';
            int rc2 = clc_intersect(reversed, n, &out2, r2, sizeof r2);
            if (rc2 != CLC_OK || !grant_equal(&out, &out2)) {
                snprintf(note, sizeof note,
                         "order-dependent meet (rc2=%d %s)", rc2, def(r2, ""));
                ok = 0;
            }
            clc_grant_clear(&out2);
        } else {
            if (reason[0] == '\0') {
                snprintf(note, sizeof note, "deny without a reason");
                ok = 0;
            }
        }
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        if (!ok) {
            printf("%-10s FAIL %s\n", id, note);
        }
        clc_grant_clear(&out);
        for (size_t i = 0; i < n; i++) {
            clc_grant_clear(&sources[i]);
        }
    }
    cJSON_Delete(root);
    printf("intersection-property: Total %d | Pass %d | Fail %d\n", pass + fail,
           pass, fail);
    return fail;
}

/* ── suite 2: containment forward closure ───────────────────────────── */

static int run_containment_property(const char *path) {
    char *data = slurp(path);
    if (data == NULL) {
        fprintf(stderr, "clc_property_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        return -1;
    }
    const cJSON *cases = o(root, "cases");
    const cJSON *opsj = o(root, "ops");
    size_t nops = 0;
    for (const cJSON *it = opsj != NULL ? opsj->child : NULL; it != NULL;
         it = it->next) {
        nops++;
    }
    clc_operation_t *ops = calloc(nops ? nops : 1, sizeof *ops);
    size_t oi = 0;
    for (const cJSON *it = opsj != NULL ? opsj->child : NULL; it != NULL;
         it = it->next, oi++) {
        op_from_json(&ops[oi], it);
    }
    int pass = 0, fail = 0, mutual = 0;
    for (const cJSON *v = cases != NULL ? cases->child : NULL; v != NULL;
         v = v->next) {
        const char *id = def(s(v, "id"), "?");
        clc_grant_t parent, child;
        grant_from_json(&parent, o(v, "parent"));
        grant_from_json(&child, o(v, "child"));
        char reason[512];
        reason[0] = '\0';
        int pc = clc_contains(&parent, &child, reason, sizeof reason) == CLC_OK;
        reason[0] = '\0';
        int cp = clc_contains(&child, &parent, reason, sizeof reason) == CLC_OK;
        int ok = 1;
        char note[1024] = "";
        for (size_t i = 0; i < nops && ok; i++) {
            char r2[512];
            r2[0] = '\0';
            int ec = clc_entails(&child, &ops[i], r2, sizeof r2);
            char r3[512];
            r3[0] = '\0';
            int ep = clc_entails(&parent, &ops[i], r3, sizeof r3);
            if (pc && ec && !ep) {
                snprintf(note, sizeof note,
                         "closure: Contains(P,C) but C entails op %zu and P does not",
                         i);
                ok = 0;
            }
            if (pc && cp && ec != ep) {
                snprintf(note, sizeof note,
                         "antisymmetry: mutual containment but op %zu differs (%d vs %d)",
                         i, ec, ep);
                ok = 0;
            }
        }
        if (pc && cp) {
            mutual++;
        }
        if (ok) {
            pass++;
        } else {
            fail++;
            printf("%-18s FAIL %s\n", id, note);
        }
        clc_grant_clear(&parent);
        clc_grant_clear(&child);
    }
    for (size_t i = 0; i < nops; i++) {
        clc_operation_clear(&ops[i]);
    }
    free(ops);
    cJSON_Delete(root);
    printf("containment-property: Total %d | Pass %d | Fail %d | mutual pairs %d\n",
           pass + fail, pass, fail, mutual);
    return fail;
}


/* ── suite 3: BoundMeet property (§6.6) ─────────────────────────────── */

static int run_meet_property(const char *path) {
    char *data = slurp(path);
    if (data == NULL) {
        fprintf(stderr, "clc_property_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        return -1;
    }
    const cJSON *opsj = o(root, "ops");
    size_t nops = 0;
    for (const cJSON *it = opsj != NULL ? opsj->child : NULL; it != NULL;
         it = it->next) {
        nops++;
    }
    clc_operation_t *ops = calloc(nops ? nops : 1, sizeof *ops);
    size_t oi = 0;
    for (const cJSON *it = opsj != NULL ? opsj->child : NULL; it != NULL;
         it = it->next, oi++) {
        op_from_json(&ops[oi], it);
    }
    int pass = 0, fail = 0;
    for (const cJSON *v = o(root, "cases") != NULL ? o(root, "cases")->child
                                                  : NULL;
         v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const cJSON *sj = o(v, "sources");
        clc_grant_t sources[64];
        size_t n = 0;
        for (const cJSON *it = sj != NULL ? sj->child : NULL; it != NULL;
             it = it->next) {
            grant_from_json(&sources[n], it);
            n++;
        }
        clc_grant_t out;
        clc_grant_init(&out);
        char reason[512];
        reason[0] = '\0';
        int rc = clc_intersect(sources, n, &out, reason, sizeof reason);
        char note[1024] = "";
        int ok = 1;
        if (rc == CLC_OK) {
            clc_grant_t rev[64];
            for (size_t i = 0; i < n; i++) {
                rev[i] = sources[n - 1 - i];
            }
            clc_grant_t out2;
            clc_grant_init(&out2);
            char r2[512];
            r2[0] = '\0';
            int rc2 = clc_intersect(rev, n, &out2, r2, sizeof r2);
            if (rc2 != CLC_OK || !grant_equal(&out, &out2)) {
                snprintf(note, sizeof note, "order-dependent meet (rc2=%d)", rc2);
                ok = 0;
            }
            clc_grant_clear(&out2);
            for (size_t i = 0; i < nops && ok; i++) {
                char r3[512];
                r3[0] = '\0';
                if (!clc_entails(&out, &ops[i], r3, sizeof r3)) {
                    continue;
                }
                for (size_t j = 0; j < n; j++) {
                    char r4[512];
                    r4[0] = '\0';
                    if (!clc_entails(&sources[j], &ops[i], r4, sizeof r4)) {
                        snprintf(note, sizeof note,
                                 "meet entails op %zu but source %zu does not (%s)",
                                 i, j, def(r4, ""));
                        ok = 0;
                        break;
                    }
                }
            }
        } else if (reason[0] == '\0') {
            snprintf(note, sizeof note, "deny without a reason");
            ok = 0;
        }
        if (ok) {
            pass++;
        } else {
            fail++;
            printf("%-10s FAIL %s\n", id, note);
        }
        clc_grant_clear(&out);
        for (size_t i = 0; i < n; i++) {
            clc_grant_clear(&sources[i]);
        }
    }
    for (size_t i = 0; i < nops; i++) {
        clc_operation_clear(&ops[i]);
    }
    free(ops);
    cJSON_Delete(root);
    printf("meet-property: Total %d | Pass %d | Fail %d\n", pass + fail, pass,
           fail);
    return fail;
}

/* ── entry point ─────────────────────────────────────────────────────── */

int main(void) {
    int total_fail = 0;
    int f = run_intersection_property(env_or(
        "CLC_PROPERTY_CASES",
        "../capability/data/_vectors/clc-v1/property-cases.json"));
    total_fail += f > 0 ? 1 : 2 * (f < 0);
    f = run_containment_property(env_or(
        "CLC_D_CONTAINMENT_PROPERTY",
        "../capability/data/_vectors/clc-d/containment-property-cases.json"));
    total_fail += f > 0 ? 1 : 2 * (f < 0);
    f = run_meet_property(env_or(
        "CLC_PARAM_BOUNDS_MEET_PROPERTY",
        "../capability/data/_vectors/clc-v1/param-bounds-meet-property-cases.json"));
    total_fail += f > 0 ? 1 : 2 * (f < 0);
    printf(total_fail ? "SUITE FAILURES\n" : "ALL SUITES PASS\n");
    return total_fail ? 1 : 0;
}
