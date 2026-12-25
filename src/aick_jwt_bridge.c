/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

#include "aick_jwt_bridge.h"

#include <stdio.h>
#include <string.h>

int aick_jwt_plugin_from_gateway_registry(
    const char *scheme, const char *id, const cJSON *params,
    const aick_jwt_request_ctx_t *ctx, char *reason, size_t rn, void *ud) {
    (void)id;
    aick_plugin_registry_t *reg = (aick_plugin_registry_t *)ud;
    if (reg == NULL) {
        snprintf(reason, rn, "plugin: no plugin for scheme \"%s\"",
                 scheme != NULL ? scheme : "");
        return 1;
    }
    aick_plugin_result_t res;
    char err[256] = "";
    int rc = aick_plugin_execute(reg, scheme, (void *)params, (void *)ctx,
                                 &res, err, sizeof err);
    if (rc != 0) {
        snprintf(reason, rn, "%s", err[0] ? err : "plugin execution failed");
        return 1;
    }
    if (res.decision == AICK_PLUGIN_DENY) {
        snprintf(reason, rn, "%s", res.reason[0] ? res.reason
                                                  : "denied by scheme plugin");
        return 1;
    }
    return 0;
}
