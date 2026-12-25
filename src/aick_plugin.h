/* SPDX-License-Identifier: Apache-2.0 */
/* SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

/* Capability plugin registry (pki.PluginRegistry / aic-verifier plugin.go).
 * Extension point: scheme-keyed executor lookup for the capability pipeline.
 * Error texts mirror the pki registry. */

#ifndef OPENAI_SRC_AICK_PLUGIN_H
#define OPENAI_SRC_AICK_PLUGIN_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* PluginDecision constants (pki). */
#define AICK_PLUGIN_ALLOW 0
#define AICK_PLUGIN_DENY  1
#define AICK_PLUGIN_BYPASS 2

typedef struct {
    int  decision;      /* AICK_PLUGIN_* */
    char reason[257];
} aick_plugin_result_t;

typedef struct aick_plugin_registry aick_plugin_registry_t;

/* Execute an operation against a scheme's plugin.  cap/ctx are the AIC
 * capability and plugin context (opaque here); fill *decision and reason.
 * Return 0 on an executed decision, non-zero on a plugin error. */
typedef int (*aick_plugin_exec_fn)(void *cap, void *ctx, void *ud,
                                   int *decision, char *reason, size_t rn);

aick_plugin_registry_t *aick_plugin_registry_new(void);
void aick_plugin_registry_free(aick_plugin_registry_t *r);

/* Register; errors mirror pki.Register: nil fn, empty scheme, duplicate. */
int aick_plugin_register(aick_plugin_registry_t *r, const char *scheme,
                         aick_plugin_exec_fn fn, void *ud, char *err,
                         size_t ern);

/* 1 when a scheme is registered, else 0. */
int aick_plugin_find(const aick_plugin_registry_t *r, const char *scheme);

/* Find + execute; fills aick_plugin_result_t.  Returns 0 and sets *res on
 * success, -1 with err ("plugin: no plugin for scheme %q" etc.). */
int aick_plugin_execute(aick_plugin_registry_t *r, const char *scheme,
                        void *cap, void *ctx, aick_plugin_result_t *res,
                        char *err, size_t ern);

size_t aick_plugin_count(const aick_plugin_registry_t *r);

#ifdef __cplusplus
}
#endif

#endif /* OPENAI_SRC_AICK_PLUGIN_H */