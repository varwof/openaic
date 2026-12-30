/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reference PostgreSQL (libpq) replay store for AIC_replay_set_store().
 * Uses a UNIQUE/PRIMARY KEY nonce and atomic INSERT ... ON CONFLICT DO UPDATE
 * with server-clock expiry; suitable for multi-process/distributed PostgreSQL.
 */
#ifndef AICK_REPLAY_POSTGRES_H
#define AICK_REPLAY_POSTGRES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aick_replay_postgres_st AICK_REPLAY_POSTGRES_STORE;

/* conninfo is a libpq connection string (e.g. "host=... port=5432 user=..."). */
AICK_REPLAY_POSTGRES_STORE *aick_replay_postgres_new(
    const char *conninfo, uint32_t default_ttl_seconds);
void aick_replay_postgres_free(AICK_REPLAY_POSTGRES_STORE *store);

/* AIC_replay_store_cb-compatible callback; arg is AICK_REPLAY_POSTGRES_STORE*. */
int aick_replay_postgres_check(const unsigned char *nonce, size_t nonce_len,
                               uint32_t ttl_seconds, void *arg);

#ifdef __cplusplus
}
#endif

#endif
