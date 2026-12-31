/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "replay_store_mysql.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__has_include)
# if __has_include(<mysql.h>)
#  include <mysql.h>
# elif __has_include(<mysql/mysql.h>)
#  include <mysql/mysql.h>
# else
#  error "MySQL/MariaDB C client header not found"
# endif
#else
# include <mysql.h>
#endif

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

#define AICK_MYSQL_POOL_SIZE 4
#define AICK_MYSQL_ERR_LOCK_WAIT_TIMEOUT 1205
#define AICK_MYSQL_ERR_LOCK_DEADLOCK 1213

struct aick_replay_mysql_st {
    char *host;
    char *port;
    char *user;
    char *password;
    char *database;
    char *unix_socket;
    uint32_t default_ttl_seconds;
    aick_mutex_t lock;
    MYSQL *pool[AICK_MYSQL_POOL_SIZE];
    size_t npool;
};

static char *dup_string(const char *s)
{
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (d != NULL)
        memcpy(d, s, n + 1);
    return d;
}

static int copy_opt(const char *src, char **dst)
{
    *dst = NULL;
    if (src == NULL || src[0] == '\0')
        return 0;
    *dst = dup_string(src);
    return *dst != NULL ? 0 : -1;
}

AICK_REPLAY_MYSQL_STORE *aick_replay_mysql_new(
    const AICK_REPLAY_MYSQL_OPTS *opts)
{
    AICK_REPLAY_MYSQL_STORE *s;

    if (opts == NULL || opts->host == NULL || opts->host[0] == '\0'
        || opts->user == NULL || opts->user[0] == '\0'
        || opts->database == NULL || opts->database[0] == '\0'
        || opts->default_ttl_seconds == 0)
        return NULL;
    s = calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    mutex_init(&s->lock);
    s->host = dup_string(opts->host);
    s->user = dup_string(opts->user);
    s->database = dup_string(opts->database);
    s->default_ttl_seconds = opts->default_ttl_seconds;
    if (s->host == NULL || s->user == NULL || s->database == NULL
        || copy_opt(opts->port, &s->port) != 0
        || copy_opt(opts->password, &s->password) != 0
        || copy_opt(opts->unix_socket, &s->unix_socket) != 0) {
        aick_replay_mysql_free(s);
        return NULL;
    }
    return s;
}

void aick_replay_mysql_free(AICK_REPLAY_MYSQL_STORE *store)
{
    size_t i;

    if (store == NULL)
        return;
    for (i = 0; i < store->npool; i++) {
        if (store->pool[i] != NULL)
            mysql_close(store->pool[i]);
    }
    store->npool = 0;
    mutex_destroy(&store->lock);
    free(store->host);
    free(store->port);
    free(store->user);
    free(store->password);
    free(store->database);
    free(store->unix_socket);
    free(store);
}

static MYSQL *open_mysql_conn(AICK_REPLAY_MYSQL_STORE *s)
{
    MYSQL *conn = mysql_init(NULL);
    unsigned int port = 3306;
    unsigned int timeout = 5;

    if (conn == NULL)
        return NULL;
    if (s->port != NULL)
        port = (unsigned int)atoi(s->port);
    mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
    mysql_options(conn, MYSQL_OPT_READ_TIMEOUT, &timeout);
    mysql_options(conn, MYSQL_OPT_WRITE_TIMEOUT, &timeout);
    if (mysql_real_connect(conn, s->host, s->user,
                           s->password != NULL ? s->password : "",
                           s->database, port, s->unix_socket, 0) == NULL) {
        mysql_close(conn);
        return NULL;
    }
    if (mysql_query(conn,
                    "CREATE TABLE IF NOT EXISTS aic_replay_nonce ("
                    " nonce VARBINARY(128) NOT NULL PRIMARY KEY,"
                    " expires_at BIGINT NOT NULL,"
                    " KEY aic_replay_nonce_expires (expires_at)"
                    ") ENGINE=InnoDB") != 0) {
        mysql_close(conn);
        return NULL;
    }
    return conn;
}

static MYSQL *acquire_conn(AICK_REPLAY_MYSQL_STORE *s)
{
    MYSQL *conn = NULL;

    mutex_lock(&s->lock);
    if (s->npool > 0)
        conn = s->pool[--s->npool];
    mutex_unlock(&s->lock);
    if (conn == NULL)
        conn = open_mysql_conn(s);
    return conn;
}

static void release_conn(AICK_REPLAY_MYSQL_STORE *s, MYSQL *conn)
{
    int pooled = 0;

    if (conn == NULL)
        return;
    mutex_lock(&s->lock);
    if (s->npool < AICK_MYSQL_POOL_SIZE) {
        s->pool[s->npool++] = conn;
        pooled = 1;
    }
    mutex_unlock(&s->lock);
    if (!pooled)
        mysql_close(conn);
}

int aick_replay_mysql_check(const unsigned char *nonce, size_t nonce_len,
                            uint32_t ttl_seconds, void *arg)
{
    static const char hex[] = "0123456789abcdef";
    AICK_REPLAY_MYSQL_STORE *s = arg;
    char *hexnonce = NULL;
    char *del_sql = NULL;
    char *ins_sql = NULL;
    uint32_t ttl;
    size_t i, sql_cap;
    int attempt;
    int result = 0;

    if (s == NULL || nonce == NULL || nonce_len == 0 || nonce_len > 128)
        return 0;
    ttl = ttl_seconds != 0 ? ttl_seconds : s->default_ttl_seconds;
    if (ttl == 0)
        return 0;
    hexnonce = malloc(nonce_len * 2 + 1);
    if (hexnonce == NULL)
        return 0;
    for (i = 0; i < nonce_len; i++) {
        hexnonce[i * 2] = hex[nonce[i] >> 4];
        hexnonce[i * 2 + 1] = hex[nonce[i] & 0x0f];
    }
    hexnonce[nonce_len * 2] = '\0';
    sql_cap = strlen(hexnonce) + 256;
    del_sql = malloc(sql_cap);
    ins_sql = malloc(sql_cap + 32);
    if (del_sql == NULL || ins_sql == NULL)
        goto out;
    snprintf(del_sql, sql_cap,
             "DELETE FROM aic_replay_nonce WHERE nonce=X'%s' "
             "AND expires_at<=UNIX_TIMESTAMP()", hexnonce);
    snprintf(ins_sql, sql_cap + 32,
             "INSERT IGNORE INTO aic_replay_nonce(nonce, expires_at) "
             "VALUES (X'%s', UNIX_TIMESTAMP()+%u)", hexnonce, ttl);

    for (attempt = 0; attempt < 3; attempt++) {
        MYSQL *conn = acquire_conn(s);
        int in_tx = 0;
        int ret;
        unsigned int err = 0;

        if (conn == NULL)
            continue;
        if (mysql_query(conn, "START TRANSACTION") != 0) {
            err = mysql_errno(conn);
            goto fail;
        }
        in_tx = 1;
        if (mysql_query(conn, del_sql) != 0
            || mysql_query(conn, ins_sql) != 0) {
            err = mysql_errno(conn);
            goto fail;
        }
        ret = mysql_affected_rows(conn) == 1 ? 1 : 0;
        if (mysql_query(conn, "COMMIT") != 0) {
            err = mysql_errno(conn);
            goto fail;
        }
        in_tx = 0;
        if (ret == 1)
            (void)mysql_query(conn,
                              "DELETE FROM aic_replay_nonce "
                              "WHERE expires_at<=UNIX_TIMESTAMP()");
        release_conn(s, conn);
        result = ret;
        goto out;
fail:
        if (in_tx)
            (void)mysql_query(conn, "ROLLBACK");
        if (err == AICK_MYSQL_ERR_LOCK_DEADLOCK
            || err == AICK_MYSQL_ERR_LOCK_WAIT_TIMEOUT) {
            release_conn(s, conn);
        } else {
            mysql_close(conn);
        }
        continue;
    }
out:
    free(hexnonce);
    free(del_sql);
    free(ins_sql);
    return result;
}
