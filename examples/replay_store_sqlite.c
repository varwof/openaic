/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "replay_store_sqlite.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct aick_replay_sqlite_st {
    char *path;
    uint32_t default_ttl_seconds;
};

static char *dup_string(const char *s)
{
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (d != NULL)
        memcpy(d, s, n + 1);
    return d;
}

AICK_REPLAY_SQLITE_STORE *aick_replay_sqlite_new(const char *path,
                                                 uint32_t default_ttl_seconds)
{
    AICK_REPLAY_SQLITE_STORE *s;

    if (path == NULL || path[0] == '\0' || default_ttl_seconds == 0)
        return NULL;
    s = calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    s->path = dup_string(path);
    if (s->path == NULL) {
        free(s);
        return NULL;
    }
    s->default_ttl_seconds = default_ttl_seconds;
    return s;
}

void aick_replay_sqlite_free(AICK_REPLAY_SQLITE_STORE *store)
{
    if (store == NULL)
        return;
    free(store->path);
    free(store);
}

static int exec_sql(sqlite3 *db, const char *sql)
{
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK ? 0 : -1;
}

int aick_replay_sqlite_check(const unsigned char *nonce, size_t nonce_len,
                             uint32_t ttl_seconds, void *arg)
{
    AICK_REPLAY_SQLITE_STORE *s = arg;
    sqlite3 *db = NULL;
    sqlite3_stmt *ins = NULL;
    sqlite3_stmt *clean = NULL;
    uint32_t ttl;
    sqlite3_int64 now, expires;
    int ret = 0;
    int rc;

    if (s == NULL || s->path == NULL || nonce == NULL || nonce_len == 0
        || nonce_len > 128)
        return 0;
    ttl = ttl_seconds != 0 ? ttl_seconds : s->default_ttl_seconds;
    if (ttl == 0)
        return 0;
    if (sqlite3_open_v2(s->path, &db,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE
                            | SQLITE_OPEN_FULLMUTEX,
                        NULL) != SQLITE_OK)
        goto out;
    sqlite3_busy_timeout(db, 5000);
    if (exec_sql(db,
                 "CREATE TABLE IF NOT EXISTS aic_replay_nonce ("
                 "nonce BLOB PRIMARY KEY, expires_at INTEGER NOT NULL);"
                 "CREATE INDEX IF NOT EXISTS aic_replay_nonce_expires "
                 "ON aic_replay_nonce(expires_at);") != 0
        || exec_sql(db, "BEGIN IMMEDIATE;") != 0)
        goto out;
    now = (sqlite3_int64)time(NULL);
    expires = now + (sqlite3_int64)ttl;
    if (sqlite3_prepare_v2(
            db,
            "INSERT INTO aic_replay_nonce(nonce, expires_at) "
            "VALUES (?1, ?2) "
            "ON CONFLICT(nonce) DO UPDATE SET expires_at=excluded.expires_at "
            "WHERE aic_replay_nonce.expires_at <= ?3;",
            -1, &ins, NULL) != SQLITE_OK
        || sqlite3_bind_blob(ins, 1, nonce, (int)nonce_len,
                             SQLITE_TRANSIENT) != SQLITE_OK
        || sqlite3_bind_int64(ins, 2, expires) != SQLITE_OK
        || sqlite3_bind_int64(ins, 3, now) != SQLITE_OK)
        goto rollback;
    rc = sqlite3_step(ins);
    if (rc != SQLITE_DONE)
        goto rollback;
    ret = sqlite3_changes(db) == 1 ? 1 : 0;

    /* Opportunistic expiry cleanup; failures are non-fatal for the result. */
    if (sqlite3_prepare_v2(db,
                           "DELETE FROM aic_replay_nonce WHERE expires_at <= ?1;",
                           -1, &clean, NULL) == SQLITE_OK
        && sqlite3_bind_int64(clean, 1, now) == SQLITE_OK)
        (void)sqlite3_step(clean);

    if (exec_sql(db, "COMMIT;") != 0)
        ret = 0;
    goto out;

rollback:
    (void)exec_sql(db, "ROLLBACK;");
    ret = 0;
out:
    if (clean != NULL)
        sqlite3_finalize(clean);
    if (ins != NULL)
        sqlite3_finalize(ins);
    if (db != NULL)
        sqlite3_close(db);
    return ret;
}
