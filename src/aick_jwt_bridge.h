/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

/* Adapter: use existing gateway aick_plugin registry as an AIC-JWT step9
 * scheme plugin callback.  The registry is passed as callback ud; plugin
 * execute receives the capability params cJSON as cap and the AIC-JWT request
 * context as ctx. */
#ifndef OPENAI_SRC_AICK_JWT_BRIDGE_H
#define OPENAI_SRC_AICK_JWT_BRIDGE_H

#include <cJSON.h>
#include "aick.h"
#include "aick_plugin.h"

#ifdef __cplusplus
extern "C" {
#endif

int aick_jwt_plugin_from_gateway_registry(
    const char *scheme, const char *id, const cJSON *params,
    const aick_jwt_request_ctx_t *ctx, char *reason, size_t rn, void *ud);

#ifdef __cplusplus
}
#endif

#endif
