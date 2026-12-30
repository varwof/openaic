/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reference Redis replay store for AIC_replay_set_store().
 * Uses an atomic Redis SET key 1 NX PX ttl_ms command; +OK means fresh,
 * nil/error means replay or store failure (fail closed).
 *
 * Plain TCP only (no TLS/AUTH unless password is provided); use a trusted
 * network, stunnel, or a TLS-capable proxy for untrusted links.
 */
#ifndef AICK_REPLAY_REDIS_H
#define AICK_REPLAY_REDIS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aick_replay_redis_st AICK_REPLAY_REDIS_STORE;

/* default_ttl_seconds must be > 0; used when the callback ttl is 0. */
AICK_REPLAY_REDIS_STORE *aick_replay_redis_new(const char *host,
                                               const char *port,
                                               const char *key_prefix,
                                               const char *password,
                                               uint32_t default_ttl_seconds);
void aick_replay_redis_free(AICK_REPLAY_REDIS_STORE *store);

/* AIC_replay_store_cb-compatible callback; arg is AICK_REPLAY_REDIS_STORE*. */
int aick_replay_redis_check(const unsigned char *nonce, size_t nonce_len,
                            uint32_t ttl_seconds, void *arg);

#ifdef __cplusplus
}
#endif

#endif
