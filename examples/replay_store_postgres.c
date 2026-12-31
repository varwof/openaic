/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "replay_store_postgres.h"

#include <libpq-fe.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
# include <windows.h>
typedef CRITICAL_SECTION aick_mutex_t;
static void mutex_init(aick_mutex_t *m) { InitializeCriticalSection(m); }
static void mutex_lock(aick_mutex_t *m) { EnterCriticalSection(m); }
static void mutex_unlock(aick_mutex_t *m) { LeaveCriticalSection(m); }
static void mutex_destroy(aick_mutex_t *m) { DeleteCriticalSection(m); }
#else
# include <pthread.h>
typedef pthread_mutex_t aick_mutex_t;
static void mutex_init(aick_mutex_t *m) { (void)pthread_mutex_init(m, NULL); }
static void mutex_lock(aick_mutex_t *m) { (void)pthread_mutex_lock(m); }
static void mutex_unlock(aick_mutex_t *m) { (void)pthread_mutex_unlock(m); }
static void mutex_destroy(aick_mutex_t *m) { (void)pthread_mutex_destroy(m); }
#endif

#define AICK_PG_POOL_SIZE 4

struct aick_replay_postgres_st {
    char *conninfo;
    uint32_t default_ttl_seconds;
    aick_mutex_t lock;
    PGconn *pool[AICK_PG_POOL_SIZE];
    size_t npool;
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
    mutex_init(&s->lock);
    s->conninfo = dup_string(conninfo);
    if (s->conninfo == NULL) {
        mutex_destroy(&s->lock);
        free(s);
        return NULL;
    }
    s->default_ttl_seconds = default_ttl_seconds;
    return s;
}

void aick_replay_postgres_free(AICK_REPLAY_POSTGRES_STORE *store)
{
    size_t i;

    if (store == NULL)
        return;
    for (i = 0; i < store->npool; i++) {
        if (store->pool[i] != NULL)
            PQfinish(store->pool[i]);
    }
    store->npool = 0;
    mutex_destroy(&store->lock);
    free(store->conninfo);
    free(store);
}

static PGconn *open_conn(const char *conninfo)
{
    PGconn *conn = PQconnectdb(conninfo);
    PGresult *res;

    if (conn == NULL || PQstatus(conn) != CONNECTION_OK) {
        if (conn != NULL)
            PQfinish(conn);
        return NULL;
    }
    res = PQexec(conn, schema_sql);
    if (res == NULL || PQresultStatus(res) != PGRES_COMMAND_OK) {
        if (res != NULL)
            PQclear(res);
        PQfinish(conn);
        return NULL;
    }
    PQclear(res);
    return conn;
}

static PGconn *acquire_conn(AICK_REPLAY_POSTGRES_STORE *s)
{
    PGconn *conn = NULL;

    mutex_lock(&s->lock);
    if (s->npool > 0)
        conn = s->pool[--s->npool];
    mutex_unlock(&s->lock);
    if (conn == NULL)
        conn = open_conn(s->conninfo);
    return conn;
}

static void release_conn(AICK_REPLAY_POSTGRES_STORE *s, PGconn *conn)
{
    int pooled = 0;

    if (conn == NULL)
        return;
    if (PQstatus(conn) != CONNECTION_OK) {
        PQfinish(conn);
        return;
    }
    mutex_lock(&s->lock);
    if (s->npool < AICK_PG_POOL_SIZE) {
        s->pool[s->npool++] = conn;
        pooled = 1;
    }
    mutex_unlock(&s->lock);
    if (!pooled)
        PQfinish(conn);
}

int aick_replay_postgres_check(const unsigned char *nonce, size_t nonce_len,
                               uint32_t ttl_seconds, void *arg)
{
    static const char hex[] = "0123456789abcdef";
    AICK_REPLAY_POSTGRES_STORE *s = arg;
    char *hexnonce = NULL;
    char ttl_buf[32];
    const char *params[2];
    uint32_t ttl;
    size_t i;
    int attempt;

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
    params[0] = hexnonce;
    params[1] = ttl_buf;

    for (attempt = 0; attempt < 3; attempt++) {
        PGconn *conn = acquire_conn(s);
        PGresult *res;

        if (conn == NULL)
            continue;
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
        if (res != NULL && PQresultStatus(res) == PGRES_TUPLES_OK) {
            int fresh = PQntuples(res) == 1 ? 1 : 0;
            const char *sqlstate = PQresultErrorField(res, PG_DIAG_SQLSTATE);
            (void)sqlstate;
            PQclear(res);
            if (fresh) {
                PGresult *clean = PQexec(
                    conn,
                    "DELETE FROM aic_replay_nonce WHERE expires_at <= "
                    "floor(extract(epoch from now()))::bigint");
                if (clean != NULL)
                    PQclear(clean);
            }
            release_conn(s, conn);
            free(hexnonce);
            return fresh;
        }
        if (res != NULL)
            PQclear(res);
        PQfinish(conn);
    }
    free(hexnonce);
    return 0;
}
