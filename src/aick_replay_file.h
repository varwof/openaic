/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reference POSIX file-backed replay store for AIC_replay_set_store().
 * Single-host only; multi-instance deployments should use a shared atomic
 * store (e.g. Redis SET NX PX or SQL).
 */
#ifndef AICK_REPLAY_FILE_H
#define AICK_REPLAY_FILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aick_replay_file_store_st AICK_REPLAY_FILE_STORE;

AICK_REPLAY_FILE_STORE *aick_replay_file_new(const char *dir);
void aick_replay_file_free(AICK_REPLAY_FILE_STORE *store);

/* AIC_replay_store_cb-compatible callback; arg is AICK_REPLAY_FILE_STORE*. */
int aick_replay_file_check(const unsigned char *nonce, size_t nonce_len,
                           uint32_t ttl_seconds, void *arg);

#ifdef __cplusplus
}
#endif

#endif
