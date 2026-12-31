/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reference Redis replay store for AIC_replay_set_store().
 * Uses an atomic Redis SET key 1 NX PX ttl_ms command; +OK means fresh,
 * nil/error means replay or store failure (fail closed).
 *
 * Supports bounded per-store connection reuse and optional TLS (with server
 * certificate/hostname verification by default).
 */
#ifndef AICK_REPLAY_REDIS_H
#define AICK_REPLAY_REDIS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aick_replay_redis_st AICK_REPLAY_REDIS_STORE;

typedef struct {
    const char *host;             /* required, e.g. "127.0.0.1" or "localhost" */
    const char *port;             /* required, e.g. "6379" */
    const char *key_prefix;       /* required, e.g. "openaic:replay:" */
    const char *password;         /* optional Redis AUTH password */
    uint32_t default_ttl_seconds; /* required > 0; used when ttl arg is 0 */
    uint32_t pool_size;           /* idle connection pool (0 = default 4, max 64) */
    uint32_t io_timeout_ms;       /* connect/send/recv timeout (0 = default 5000) */
    int use_tls;                  /* 0 = plain TCP, 1 = TLS */
    int verify_peer;              /* TLS only: verify server cert + hostname */
    const char *ca_file;          /* TLS only: optional CA PEM (NULL = system) */
    const char *client_cert;      /* TLS only: optional client cert PEM */
    const char *client_key;       /* TLS only: optional client key PEM */
} AICK_REPLAY_REDIS_OPTS;

/* Plain TCP convenience constructor. */
AICK_REPLAY_REDIS_STORE *aick_replay_redis_new(const char *host,
                                               const char *port,
                                               const char *key_prefix,
                                               const char *password,
                                               uint32_t default_ttl_seconds);

/* Extended constructor with TLS/mTLS options. */
AICK_REPLAY_REDIS_STORE *aick_replay_redis_new_ex(
    const AICK_REPLAY_REDIS_OPTS *opts);

void aick_replay_redis_free(AICK_REPLAY_REDIS_STORE *store);

/* AIC_replay_store_cb-compatible callback; arg is AICK_REPLAY_REDIS_STORE*. */
int aick_replay_redis_check(const unsigned char *nonce, size_t nonce_len,
                            uint32_t ttl_seconds, void *arg);

#ifdef __cplusplus
}
#endif

#endif
