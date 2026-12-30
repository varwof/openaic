/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests the reference SQLite replay store (single process, TTL, and
 * multi-process contention when fork() is available).
 */
#include "replay_store_sqlite.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
# include <windows.h>
# define SLEEP_SEC(n) Sleep((DWORD)((n) * 1000))
#else
# include <sys/wait.h>
# include <unistd.h>
# define SLEEP_SEC(n) sleep(n)
#endif

static const char *db_path = "openaic-replay-sqlite-test.db";
static int failures = 0;

#define CHECK(c,m) do { if (c) { printf("ok:   %s\n", m); } \
    else { printf("FAIL: %s\n", m); failures++; } } while (0)

static int child_add(const char *path)
{
    AICK_REPLAY_SQLITE_STORE *s = aick_replay_sqlite_new(path, 5);
    int ok;

    if (s == NULL)
        return 2;
    ok = aick_replay_sqlite_check((const unsigned char *)"race", 4, 0, s);
    aick_replay_sqlite_free(s);
    return ok == 1 ? 0 : 2;
}

int main(void)
{
    unsigned char n1[32], n2[32], n3[32];
    AICK_REPLAY_SQLITE_STORE *s1, *s2;
    int seen_ok = 0;
    int i;

    memset(n1, 0x11, sizeof(n1));
    memset(n2, 0x22, sizeof(n2));
    memset(n3, 0x33, sizeof(n3));
    remove(db_path);
    remove("openaic-replay-sqlite-test.db-wal");
    remove("openaic-replay-sqlite-test.db-shm");

    CHECK(aick_replay_sqlite_new(NULL, 5) == NULL,
          "new rejects NULL path");
    CHECK(aick_replay_sqlite_new(db_path, 0) == NULL,
          "new rejects zero default ttl");
    s1 = aick_replay_sqlite_new(db_path, 5);
    s2 = aick_replay_sqlite_new(db_path, 5);
    CHECK(s1 != NULL && s2 != NULL, "create SQLite replay stores");
    if (s1 == NULL || s2 == NULL)
        return 1;

    CHECK(aick_replay_sqlite_check(n1, sizeof(n1), 0, s1) == 1,
          "first nonce accepted");
    CHECK(aick_replay_sqlite_check(n1, sizeof(n1), 0, s1) == 0,
          "duplicate nonce rejected");
    CHECK(aick_replay_sqlite_check(n1, sizeof(n1), 0, s2) == 0,
          "replay rejected across stores");
    CHECK(aick_replay_sqlite_check(n2, sizeof(n2), 0, s2) == 1,
          "second nonce accepted");
    CHECK(aick_replay_sqlite_check(n2, sizeof(n2), 0, s1) == 0,
          "second nonce replay rejected");

    /* TTL override (1 second). */
    CHECK(aick_replay_sqlite_check(n3, sizeof(n3), 1, s1) == 1,
          "ttl nonce first accepted");
    CHECK(aick_replay_sqlite_check(n3, sizeof(n3), 1, s1) == 0,
          "ttl nonce rejected before expiry");
    SLEEP_SEC(2);
    CHECK(aick_replay_sqlite_check(n3, sizeof(n3), 1, s1) == 1,
          "ttl nonce accepted after expiry");

    aick_replay_sqlite_free(s1);
    aick_replay_sqlite_free(s2);

#ifndef _WIN32
    remove(db_path);
    for (i = 0; i < 8; i++) {
        pid_t pid = fork();
        if (pid == 0)
            _exit(child_add(db_path));
        if (pid > 0) {
            int status = 0;
            if (waitpid(pid, &status, 0) > 0 &&
                WIFEXITED(status) && WEXITSTATUS(status) == 0)
                seen_ok++;
        }
    }
    CHECK(seen_ok == 1, "exactly one process wins concurrent SQLite add");
#endif
    remove(db_path);
    remove("openaic-replay-sqlite-test.db-wal");
    remove("openaic-replay-sqlite-test.db-shm");
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
