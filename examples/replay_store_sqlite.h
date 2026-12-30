/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reference SQLite-backed replay store for AIC_replay_set_store().
 * Uses a UNIQUE(nonce) primary key + atomic UPSERT with expiry; suitable for
 * single-host or shared-local-filesystem multi-process deployments. For
 * distributed databases use the PostgreSQL/MySQL patterns in docs/policy.md.
 */
#ifndef AICK_REPLAY_SQLITE_H
#define AICK_REPLAY_SQLITE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aick_replay_sqlite_st AICK_REPLAY_SQLITE_STORE;

AICK_REPLAY_SQLITE_STORE *aick_replay_sqlite_new(const char *path,
                                                 uint32_t default_ttl_seconds);
void aick_replay_sqlite_free(AICK_REPLAY_SQLITE_STORE *store);

/* AIC_replay_store_cb-compatible callback; arg is AICK_REPLAY_SQLITE_STORE*. */
int aick_replay_sqlite_check(const unsigned char *nonce, size_t nonce_len,
                             uint32_t ttl_seconds, void *arg);

#ifdef __cplusplus
}
#endif

#endif
