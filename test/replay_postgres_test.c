/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests the PostgreSQL replay store reference against a live PostgreSQL.
 */
#include "replay_store_postgres.h"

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

static int failures = 0;
#define CHECK(c,m) do { if (c) { printf("ok:   %s\n", m); } \
    else { printf("FAIL: %s\n", m); failures++; } } while (0)

static void make_nonce(unsigned char out[32], int salt, unsigned long long seed)
{
    memset(out, salt, 32);
    memcpy(out, &seed, sizeof(seed) < 32 ? sizeof(seed) : 32);
}

static int child_add(const char *conninfo, const unsigned char nonce[32])
{
    AICK_REPLAY_POSTGRES_STORE *s = aick_replay_postgres_new(conninfo, 5);
    int ok;

    if (s == NULL)
        return 2;
    ok = aick_replay_postgres_check(nonce, 32, 0, s);
    aick_replay_postgres_free(s);
    return ok == 1 ? 0 : 2;
}

int main(int argc, char **argv)
{
    const char *conninfo = argc > 1 ? argv[1]
        : "host=127.0.0.1 port=5432 user=postgres password=testpass dbname=openaic_test";
    unsigned char n1[32], n2[32], n3[32], race[32];
    unsigned long long seed;
    AICK_REPLAY_POSTGRES_STORE *s1, *s2;
    int seen_ok = 0;
    int i;

#ifndef _WIN32
    seed = (unsigned long long)time(NULL) ^ ((unsigned long long)getpid() << 32);
#else
    seed = (unsigned long long)time(NULL);
#endif
    make_nonce(n1, 0x11, seed);
    make_nonce(n2, 0x22, seed);
    make_nonce(n3, 0x33, seed);
    make_nonce(race, 0x55, seed);

    CHECK(aick_replay_postgres_new(NULL, 5) == NULL,
          "new rejects NULL conninfo");
    CHECK(aick_replay_postgres_new(conninfo, 0) == NULL,
          "new rejects zero default ttl");
    s1 = aick_replay_postgres_new(conninfo, 5);
    s2 = aick_replay_postgres_new(conninfo, 5);
    CHECK(s1 != NULL && s2 != NULL, "create PostgreSQL replay stores");
    if (s1 == NULL || s2 == NULL)
        return 1;

    CHECK(aick_replay_postgres_check(n1, sizeof(n1), 0, s1) == 1,
          "first nonce accepted");
    CHECK(aick_replay_postgres_check(n1, sizeof(n1), 0, s1) == 0,
          "duplicate nonce rejected");
    CHECK(aick_replay_postgres_check(n1, sizeof(n1), 0, s2) == 0,
          "replay rejected across stores");
    CHECK(aick_replay_postgres_check(n2, sizeof(n2), 0, s2) == 1,
          "second nonce accepted");
    CHECK(aick_replay_postgres_check(n2, sizeof(n2), 0, s1) == 0,
          "second nonce replay rejected");

    CHECK(aick_replay_postgres_check(n3, sizeof(n3), 1, s1) == 1,
          "ttl nonce first accepted");
    CHECK(aick_replay_postgres_check(n3, sizeof(n3), 1, s1) == 0,
          "ttl nonce rejected before expiry");
    SLEEP_SEC(2);
    CHECK(aick_replay_postgres_check(n3, sizeof(n3), 1, s1) == 1,
          "ttl nonce accepted after expiry");

    CHECK(aick_replay_postgres_check(NULL, 32, 0, s1) == 0,
          "NULL nonce rejected");
    CHECK(aick_replay_postgres_check(n1, 0, 0, s1) == 0,
          "empty nonce rejected");

    aick_replay_postgres_free(s1);
    aick_replay_postgres_free(s2);

#ifndef _WIN32
    for (i = 0; i < 8; i++) {
        pid_t pid = fork();
        if (pid == 0)
            _exit(child_add(conninfo, race));
        if (pid > 0) {
            int status = 0;
            if (waitpid(pid, &status, 0) > 0 &&
                WIFEXITED(status) && WEXITSTATUS(status) == 0)
                seen_ok++;
        }
    }
    CHECK(seen_ok == 1, "exactly one process wins concurrent PostgreSQL add");
#endif
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
