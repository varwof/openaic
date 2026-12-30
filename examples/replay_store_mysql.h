/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reference MySQL/MariaDB (libmysqlclient/libmariadb) replay store for
 * AIC_replay_set_store(). Uses a UNIQUE/PRIMARY KEY nonce, transactional
 * delete-expired + INSERT IGNORE, and server-clock expiry; suitable for
 * multi-process/distributed MySQL/MariaDB.
 */
#ifndef AICK_REPLAY_MYSQL_H
#define AICK_REPLAY_MYSQL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aick_replay_mysql_st AICK_REPLAY_MYSQL_STORE;

typedef struct {
    const char *host;
    const char *port;        /* optional, default 3306 */
    const char *user;
    const char *password;    /* optional, default empty */
    const char *database;
    const char *unix_socket; /* optional */
    uint32_t default_ttl_seconds;
} AICK_REPLAY_MYSQL_OPTS;

AICK_REPLAY_MYSQL_STORE *aick_replay_mysql_new(
    const AICK_REPLAY_MYSQL_OPTS *opts);
void aick_replay_mysql_free(AICK_REPLAY_MYSQL_STORE *store);

/* AIC_replay_store_cb-compatible callback; arg is AICK_REPLAY_MYSQL_STORE*. */
int aick_replay_mysql_check(const unsigned char *nonce, size_t nonce_len,
                            uint32_t ttl_seconds, void *arg);

#ifdef __cplusplus
}
#endif

#endif
