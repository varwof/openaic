/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "replay_store_postgres.h"

#include <libpq-fe.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct aick_replay_postgres_st {
    char *conninfo;
    uint32_t default_ttl_seconds;
};

static const char *schema_sql =
    "CREATE TABLE IF NOT EXISTS aic_replay_nonce ("
    "  nonce BYTEA PRIMARY KEY,"
    "  expires_at BIGINT NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS aic_replay_nonce_expires "
    "  ON aic_replay_nonce(expires_at);";

static char *dup_string(const char *s)
{
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (d != NULL)
        memcpy(d, s, n + 1);
    return d;
}

AICK_REPLAY_POSTGRES_STORE *aick_replay_postgres_new(
    const char *conninfo, uint32_t default_ttl_seconds)
{
    AICK_REPLAY_POSTGRES_STORE *s;

    if (conninfo == NULL || conninfo[0] == '\0'
        || default_ttl_seconds == 0)
        return NULL;
    s = calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    s->conninfo = dup_string(conninfo);
    if (s->conninfo == NULL) {
        free(s);
        return NULL;
    }
    s->default_ttl_seconds = default_ttl_seconds;
    return s;
}

void aick_replay_postgres_free(AICK_REPLAY_POSTGRES_STORE *store)
{
    if (store == NULL)
        return;
    free(store->conninfo);
    free(store);
}

int aick_replay_postgres_check(const unsigned char *nonce, size_t nonce_len,
                               uint32_t ttl_seconds, void *arg)
{
    static const char hex[] = "0123456789abcdef";
    AICK_REPLAY_POSTGRES_STORE *s = arg;
    PGconn *conn = NULL;
    PGresult *res = NULL;
    char *hexnonce = NULL;
    char ttl_buf[32];
    const char *params[2];
    uint32_t ttl;
    size_t i;
    int ret = 0;

    if (s == NULL || s->conninfo == NULL || nonce == NULL
        || nonce_len == 0 || nonce_len > 128)
        return 0;
    ttl = ttl_seconds != 0 ? ttl_seconds : s->default_ttl_seconds;
    if (ttl == 0)
        return 0;
    hexnonce = malloc(2 + nonce_len * 2 + 1);
    if (hexnonce == NULL)
        return 0;
    hexnonce[0] = '\\';
    hexnonce[1] = 'x';
    for (i = 0; i < nonce_len; i++) {
        hexnonce[2 + i * 2] = hex[nonce[i] >> 4];
        hexnonce[2 + i * 2 + 1] = hex[nonce[i] & 0x0f];
    }
    hexnonce[2 + nonce_len * 2] = '\0';
    snprintf(ttl_buf, sizeof(ttl_buf), "%u", ttl);

    conn = PQconnectdb(s->conninfo);
    if (conn == NULL || PQstatus(conn) != CONNECTION_OK)
        goto out;
    res = PQexec(conn, schema_sql);
    if (res == NULL || PQresultStatus(res) != PGRES_COMMAND_OK)
        goto out;
    PQclear(res);
    res = NULL;

    params[0] = hexnonce;
    params[1] = ttl_buf;
    res = PQexecParams(
        conn,
        "INSERT INTO aic_replay_nonce(nonce, expires_at) "
        "VALUES ($1::bytea, "
        "        floor(extract(epoch from now()))::bigint + $2::bigint) "
        "ON CONFLICT (nonce) DO UPDATE "
        "  SET expires_at = EXCLUDED.expires_at "
        "  WHERE aic_replay_nonce.expires_at <= "
        "        floor(extract(epoch from now()))::bigint "
        "RETURNING 1",
        2, NULL, params, NULL, NULL, 0);
    if (res != NULL && PQresultStatus(res) == PGRES_TUPLES_OK)
        ret = PQntuples(res) == 1 ? 1 : 0;
    if (ret == 1) {
        PGresult *clean = PQexec(
            conn,
            "DELETE FROM aic_replay_nonce WHERE expires_at <= "
            "floor(extract(epoch from now()))::bigint");
        if (clean != NULL)
            PQclear(clean);
    }
out:
    if (res != NULL)
        PQclear(res);
    if (conn != NULL)
        PQfinish(conn);
    free(hexnonce);
    return ret;
}
