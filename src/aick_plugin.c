/* SPDX-License-Identifier: Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

#include "aick_plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AICK_PLUGIN_MAX 64

typedef struct {
    char scheme[64];
    aick_plugin_exec_fn fn;
    void *ud;
} aick_plugin_slot_t;

struct aick_plugin_registry {
    aick_plugin_slot_t slots[AICK_PLUGIN_MAX];
    size_t n;
};

aick_plugin_registry_t *aick_plugin_registry_new(void) {
    return calloc(1, sizeof(aick_plugin_registry_t));
}

void aick_plugin_registry_free(aick_plugin_registry_t *r) {
    free(r);
}

static aick_plugin_slot_t *find_slot(const aick_plugin_registry_t *r,
                                     const char *scheme) {
    if (r == NULL || scheme == NULL)
        return NULL;
    for (size_t i = 0; i < r->n; i++) {
        if (strcmp(r->slots[i].scheme, scheme) == 0) {
            return (aick_plugin_slot_t *)&r->slots[i];
        }
    }
    return NULL;
}

int aick_plugin_register(aick_plugin_registry_t *r, const char *scheme,
                         aick_plugin_exec_fn fn, void *ud, char *err,
                         size_t ern) {
    if (r == NULL || fn == NULL) {
        if (err && ern) snprintf(err, ern, "plugin: nil plugin");
        return -1;
    }
    if (scheme == NULL || *scheme == '\0') {
        if (err && ern) snprintf(err, ern, "plugin: empty scheme");
        return -1;
    }
    if (strlen(scheme) >= sizeof r->slots[0].scheme) {
        if (err && ern) snprintf(err, ern, "plugin: scheme too long");
        return -1;
    }
    if (find_slot(r, scheme) != NULL) {
        if (err && ern) snprintf(err, ern, "plugin: scheme \"%s\" already registered", scheme);
        return -1;
    }
    if (r->n >= AICK_PLUGIN_MAX) {
        if (err && ern) snprintf(err, ern, "plugin: registry full");
        return -1;
    }
    aick_plugin_slot_t *s = &r->slots[r->n++];
    snprintf(s->scheme, sizeof s->scheme, "%s", scheme);
    s->fn = fn;
    s->ud = ud;
    return 0;
}

int aick_plugin_find(const aick_plugin_registry_t *r, const char *scheme) {
    return r != NULL && scheme != NULL && find_slot(r, scheme) != NULL ? 1 : 0;
}

int aick_plugin_execute(aick_plugin_registry_t *r, const char *scheme,
                        void *cap, void *ctx, aick_plugin_result_t *res,
                        char *err, size_t ern) {
    if (res == NULL) {
        return -1;
    }
    if (r == NULL) {
        if (err && ern) snprintf(err, ern, "plugin: nil registry");
        return -1;
    }
    aick_plugin_slot_t *s = find_slot(r, scheme);
    if (s == NULL) {
        if (err && ern) snprintf(err, ern, "plugin: no plugin for scheme \"%s\"",
                 scheme != NULL ? scheme : "");
        return -1;
    }
    if (res != NULL) {
        memset(res, 0, sizeof *res);
    }
    int decision = AICK_PLUGIN_ALLOW;
    char reason[257] = "";
    int rc = s->fn(cap, ctx, s->ud, &decision, reason, sizeof reason);
    res->decision = decision;
    snprintf(res->reason, sizeof res->reason, "%s", reason);
    return rc;
}

size_t aick_plugin_count(const aick_plugin_registry_t *r) {
    return r != NULL ? r->n : 0;
}