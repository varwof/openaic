/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * clc_d_vectors.c — CLC-D conformance vector runner for the C core.
 *
 * Mirrors register/cmd/{contains,authorize-chain}-vectors-run:
 *   ../capability/data/_vectors/clc-d/containment-vectors.json
 *   ../capability/data/_vectors/clc-d/authorize-chain-vectors.json
 *
 * Overridable with CLC_D_VECTORS / CLC_AUTHORIZE_CHAIN_VECTORS.
 *
 *   cc -o build/clc_d_vectors test/clc_d_vectors.c clc/clc.c clc/jcs.c \
 *        lib/cjson/cJSON.c -Iclc -Ilib/cjson -lm
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cJSON.h>

#include "clc.h"

/* ── small utilities ──────────────────────────────────────────────────── */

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

static const char *env_or(const char *name, const char *defv) {
    const char *e = getenv(name);
    return (e != NULL && *e != '\0') ? e : defv;
}

static const char *canonical(const char *reason, char *out, size_t outn) {
    clc_canonical_reason(def(reason, ""), out, outn);
    return out;
}

/* ── grant / operation building (deep copies; caller clears) ──────────── */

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
    if (oobj == NULL) {
        return 0;
    }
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

/* ── owned string list (unresolved comparison) ────────────────────────── */

struct sl {
    char **items;
    size_t n;
};

static void sl_from_json(struct sl *l, const cJSON *arr) {
    l->items = NULL;
    l->n = 0;
    if (arr == NULL || !cJSON_IsArray(arr)) {
        return;
    }
    size_t n = 0;
    for (const cJSON *it = arr->child; it != NULL; it = it->next) {
        n++;
    }
    l->items = calloc(n ? n : 1, sizeof(char *));
    l->n = n;
    size_t i = 0;
    for (const cJSON *it = arr->child; it != NULL; it = it->next, i++) {
        l->items[i] = strdup(def(it->valuestring, ""));
    }
}

static void sl_from_borrowed(struct sl *l, char **items, size_t n) {
    l->items = items;
    l->n = n;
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

/* ── suite 1: containment-vectors.json ────────────────────────────────── */

static int run_containment(const char *path) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_d_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        fprintf(stderr, "clc_d_vectors: cannot parse %s\n", path);
        return -1;
    }
    int pass = 0, fail = 0;
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const cJSON *expect = o(v, "expect");
        int want_contains = cJSON_IsTrue(o(expect, "contains"));
        const char *want_reason = s(expect, "reason");

        clc_grant_t parent, child;
        grant_from_json(&parent, o(v, "parent"));
        grant_from_json(&child, o(v, "child"));

        char reason[512];
        reason[0] = '\0';
        int rc = clc_contains(&parent, &child, reason, sizeof reason);
        int got_contains = (rc == CLC_OK);
        char got_reason[96];
        canonical(rc == CLC_OK ? "" : reason, got_reason, sizeof got_reason);

        int ok = got_contains == want_contains &&
                 (want_contains || want_reason == NULL ||
                  *want_reason == '\0' || strcmp(got_reason, want_reason) == 0);
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        printf("%-14s contains=%-5s reason=%-24s %s\n", id,
               got_contains ? "true" : "false", got_reason[0] ? got_reason : "-",
               ok ? "PASS" : "FAIL");
        clc_grant_clear(&parent);
        clc_grant_clear(&child);
    }
    cJSON_Delete(root);
    printf("containment: Total %d | Pass %d | Fail %d\n", pass + fail, pass,
           fail);
    return fail;
}

/* ── suite 2: authorize-chain-vectors.json ────────────────────────────── */

static int run_authorize_chain(const char *path) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_d_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        fprintf(stderr, "clc_d_vectors: cannot parse %s\n", path);
        return -1;
    }
    int pass = 0, fail = 0;
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const cJSON *expect = o(v, "expect");
        char exp_reason[96], got_reason[96];
        canonical(def(s(expect, "reason"), ""), exp_reason, sizeof exp_reason);

        clc_grant_t chain[64];
        size_t n = 0;
        const cJSON *ch = o(v, "chain");
        if (ch != NULL && cJSON_IsArray(ch)) {
            for (const cJSON *it = ch->child; it != NULL; it = it->next) {
                grant_from_json(&chain[n], it);
                n++;
            }
        }
        clc_operation_t op;
        op_from_json(&op, o(v, "request"));

        clc_decision_t *got = clc_authorize_with_chain(chain, n, &op);
        const char *got_verdict =
            got != NULL ? clc_verdict_string(got->verdict) : "error";
        canonical(got != NULL ? got->reason : "", got_reason,
                  sizeof got_reason);

        int ok = strcmp(got_verdict, def(s(expect, "verdict"), "?")) == 0 &&
                 strcmp(got_reason, exp_reason) == 0;
        if (ok && o(expect, "unresolved") != NULL) {
            struct sl want, have;
            sl_from_json(&want, o(expect, "unresolved"));
            sl_from_borrowed(&have, got != NULL ? got->unresolved : NULL,
                             got != NULL ? got->nunresolved : 0);
            ok = sl_eq(&want, &have);
            sl_free(&want);
        }
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        printf("%-8s exp=%s/%s got=%s/%s %s\n", id,
               def(s(expect, "verdict"), "?"), exp_reason[0] ? exp_reason : "-",
               got_verdict, got_reason[0] ? got_reason : "-",
               ok ? "PASS" : "FAIL");

        for (size_t i = 0; i < n; i++) {
            clc_grant_clear(&chain[i]);
        }
        clc_operation_clear(&op);
        clc_decision_free(got);
    }
    cJSON_Delete(root);
    printf("authorize-chain: Total %d | Pass %d | Fail %d\n", pass + fail,
           pass, fail);
    return fail;
}

/* ── suite 3: profile-owned mode lattice ──────────────────────────────── */

static int mode_rank(const char *mode, int *out) {
    if (mode == NULL) {
        *out = -1;
        return 0;
    }
    if (strcmp(mode, "authorized") == 0) {
        *out = 0;
        return 0;
    }
    if (strcmp(mode, "representative") == 0) {
        *out = 1;
        return 0;
    }
    return -1;
}

static const char *mode_precheck(const char *profile, const char *parent,
                                 const char *child, char *err, size_t errn) {
    if (strcmp(def(profile, ""), "aic-jwt-da->clc-v1") != 0) {
        snprintf(err, errn, "unknown mode-lattice profile");
        return NULL;
    }
    int pr = 0, cr = 0;
    if (mode_rank(parent, &pr) != 0 || mode_rank(child, &cr) != 0) {
        snprintf(err, errn, "unknown AIC-JWT delegation mode");
        return NULL;
    }
    if (pr < 0 || cr < 0) {
        return "narrows";
    }
    return cr <= pr ? "narrows" : "delegation_mode_not_narrower";
}

static int run_mode_lattice(const char *path, int *saw_mode_code) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_d_vectors: cannot read %s\n", path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        fprintf(stderr, "clc_d_vectors: cannot parse %s\n", path);
        return -1;
    }
    int pass = 0, fail = 0;
    if (saw_mode_code != NULL) {
        *saw_mode_code = 0;
    }
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const char *profile = s(v, "profile");
        const char *parent = s(v, "parent_mode");
        const char *child = s(v, "child_mode");
        char err[128] = "";
        const char *got = mode_precheck(profile, parent, child, err, sizeof err);
        const char *want = s(o(v, "expect"), "pre_check");
        int ok = got != NULL && want != NULL && strcmp(got, want) == 0;
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        if (want != NULL && strcmp(want, "delegation_mode_not_narrower") == 0 &&
            saw_mode_code != NULL) {
            *saw_mode_code = 1;
        }
        printf("%-12s %-22s exp=%-30s got=%-30s %s\n", id, def(profile, "-"),
               def(want, "-"), got != NULL ? got : err, ok ? "PASS" : "FAIL");
    }
    cJSON_Delete(root);
    printf("mode-lattice: Total %d | Pass %d | Fail %d\n", pass + fail, pass,
           fail);
    return fail;
}

/* ── suite 4: reason-collapse policy ─────────────────────────────────── */

static int collect_expect_codes(const char *path, const char *member,
                                const char *inner, int *params_surfaced) {
    long len = 0;
    char *data = slurp(path, &len);
    if (data == NULL) {
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        return -1;
    }
    int count = 0;
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *code = s(o(v, "expect"), inner);
        if (code != NULL) {
            count++;
            if (params_surfaced != NULL &&
                strcmp(member, "params_not_narrower") == 0 &&
                strcmp(code, "params_not_narrower") == 0) {
                *params_surfaced = 1;
            }
        }
    }
    cJSON_Delete(root);
    return count;
}

static int run_reason_collapse(const char *rc_path, const char *contain_path,
                               int mode_code_seen) {
    long len = 0;
    char *data = slurp(rc_path, &len);
    if (data == NULL) {
        fprintf(stderr, "clc_d_vectors: cannot read %s\n", rc_path);
        return -1;
    }
    cJSON *root = cJSON_Parse(data);
    free(data);
    if (root == NULL) {
        return -1;
    }
    int fail = 0;
    int declared = 0;
    int have_child = 0, have_params = 0, have_mode = 0;
    int params_surfaced = 0;
    collect_expect_codes(contain_path, "params_not_narrower", "reason",
                         &params_surfaced);
    for (const cJSON *v = root->child; v != NULL; v = v->next) {
        const char *id = def(s(v, "id"), "?");
        const char *code = s(v, "code");
        int collapsible = cJSON_IsTrue(o(v, "collapsible"));
        const char *to = s(v, "collapsible_to");
        declared++;
        int ok = 0;
        if (code != NULL && strcmp(code, "child_exceeds_parent") == 0) {
            have_child = 1;
            ok = collapsible && to != NULL &&
                 strcmp(to, "capability_not_authorized") == 0;
        } else if (code != NULL && strcmp(code, "params_not_narrower") == 0) {
            have_params = 1;
            ok = !collapsible && to == NULL;
        } else if (code != NULL &&
                   strcmp(code, "delegation_mode_not_narrower") == 0) {
            have_mode = 1;
            ok = !collapsible && to == NULL;
        }
        if (!ok) {
            fail++;
        }
        printf("POLICY %-4s %-6s %-28s collapsible=%d to=%s\n",
               ok ? "OK" : "FAIL", id, def(code, "?"), collapsible,
               def(to, "-"));
    }
    if (!have_child || !have_params || !have_mode || declared != 3) {
        fail++;
    }
    int distinct = 0;
    if (params_surfaced) {
        distinct++;
    } else {
        fail++;
        printf("DISTINCT FAIL params_not_narrower not surfaced\n");
    }
    if (mode_code_seen) {
        distinct++;
    } else {
        fail++;
        printf("DISTINCT FAIL delegation_mode_not_narrower not surfaced\n");
    }
    cJSON_Delete(root);
    printf("reason-collapse: policy entries %d | distinct codes surfaced %d | "
           "failures %d\n",
           declared, distinct, fail);
    return fail;
}

/* ── entry point ──────────────────────────────────────────────────────── */

int main(void) {
    const char *base = "../capability/data/_vectors/clc-d/";
    char path[512];
    char contain_path[512], mode_path[512], rc_path[512];
    int total_fail = 0;

    snprintf(path, sizeof path, "%scontainment-vectors.json", base);
    snprintf(contain_path, sizeof contain_path, "%s",
             env_or("CLC_D_VECTORS", path));
    int f = run_containment(contain_path);
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    snprintf(path, sizeof path, "%sauthorize-chain-vectors.json", base);
    f = run_authorize_chain(env_or("CLC_AUTHORIZE_CHAIN_VECTORS", path));
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    snprintf(path, sizeof path,
             "%sprofile-owned/aic-jwt-da-mode-lattice-vectors.json", base);
    snprintf(mode_path, sizeof mode_path, "%s",
             env_or("CLC_D_MODE_VECTORS", path));
    int mode_code_seen = 0;
    f = run_mode_lattice(mode_path, &mode_code_seen);
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    snprintf(path, sizeof path, "%sreason-collapse-vectors.json", base);
    snprintf(rc_path, sizeof rc_path, "%s",
             env_or("CLC_D_REASON_COLLAPSE_VECTORS", path));
    f = run_reason_collapse(rc_path, contain_path, mode_code_seen);
    total_fail += f > 0 ? 1 : 2 * (f < 0);

    printf(total_fail ? "SUITE FAILURES\n" : "ALL SUITES PASS\n");
    return total_fail ? 1 : 0;
}
