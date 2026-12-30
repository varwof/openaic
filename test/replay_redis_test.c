/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests the Redis replay store reference against a live Redis server.
 */
#include "aick_replay_redis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
# include <windows.h>
#else
# include <pthread.h>
# include <unistd.h>
typedef struct {
    AICK_REPLAY_REDIS_STORE *store;
    const unsigned char *nonce;
    int rc;
} redis_thread_arg;

static void *redis_thread_worker(void *p)
{
    redis_thread_arg *a = p;
    a->rc = aick_replay_redis_check(a->nonce, 32, 0, a->store);
    return NULL;
}
#endif

static int failures = 0;
#define CHECK(c,m) do { if (c) { printf("ok:   %s\n", m); } \
    else { printf("FAIL: %s\n", m); failures++; } } while (0)

int main(int argc, char **argv)
{
    const char *host = argc > 1 ? argv[1] : "127.0.0.1";
    const char *port = argc > 2 ? argv[2] : "6379";
    char prefix[128];
    unsigned char n1[32], n2[32], n3[32];
    AICK_REPLAY_REDIS_STORE *s1, *s2;
    int use_tls = argc > 3 && strcmp(argv[3], "tls") == 0;
    const char *ca_file = argc > 4 ? argv[4] : NULL;
    AICK_REPLAY_REDIS_OPTS opts;

    snprintf(prefix, sizeof(prefix), "openaic-test:%llu:",
             (unsigned long long)time(NULL));
    memset(n1, 0x11, sizeof(n1));
    memset(n2, 0x22, sizeof(n2));
    memset(n3, 0x33, sizeof(n3));
    memset(&opts, 0, sizeof(opts));
    opts.host = host;
    opts.port = port;
    opts.key_prefix = prefix;
    opts.default_ttl_seconds = 5;
    opts.pool_size = 2;
    opts.io_timeout_ms = 2000;
    opts.password = getenv("REDIS_PASSWORD");
    opts.use_tls = use_tls;
    opts.verify_peer = use_tls;
    opts.ca_file = ca_file;

    CHECK(aick_replay_redis_new(NULL, port, prefix, NULL, 60) == NULL,
          "new rejects NULL host");
    CHECK(aick_replay_redis_new(host, port, prefix, NULL, 0) == NULL,
          "new rejects zero default ttl");
    CHECK(aick_replay_redis_new_ex(NULL) == NULL,
          "new_ex rejects NULL opts");
    if (use_tls) {
        AICK_REPLAY_REDIS_OPTS bad = opts;
        bad.client_cert = ca_file;
        bad.client_key = NULL;
        CHECK(aick_replay_redis_new_ex(&bad) == NULL,
              "new_ex rejects client cert without key");
        s1 = aick_replay_redis_new_ex(&opts);
        CHECK(s1 != NULL, "new TLS redis store");
        if (s1 == NULL)
            return 1;
        s2 = aick_replay_redis_new_ex(&opts);
        CHECK(s2 != NULL, "second TLS store context");
    } else {
        s1 = aick_replay_redis_new(host, port, prefix, NULL, 5);
        CHECK(s1 != NULL, "new redis store");
        if (s1 == NULL)
            return 1;
        s2 = aick_replay_redis_new(host, port, prefix, NULL, 5);
        CHECK(s2 != NULL, "second store context");
    }
    if (s2 == NULL) {
        aick_replay_redis_free(s1);
        return 1;
    }
    CHECK(aick_replay_redis_check(n1, sizeof(n1), 0, s1) == 1,
          "first nonce accepted");
    CHECK(aick_replay_redis_check(n1, sizeof(n1), 0, s1) == 0,
          "duplicate nonce rejected");
    CHECK(s2 != NULL &&
          aick_replay_redis_check(n1, sizeof(n1), 0, s2) == 0,
          "replay rejected across store contexts");
    CHECK(aick_replay_redis_check(n2, sizeof(n2), 0, s2) == 1,
          "second nonce accepted");
    CHECK(aick_replay_redis_check(n2, sizeof(n2), 0, s1) == 0,
          "second nonce replay rejected");

    /* Explicit TTL override (1 second), then expiry. */
    CHECK(aick_replay_redis_check(n3, sizeof(n3), 1, s1) == 1,
          "ttl nonce first accepted");
    CHECK(aick_replay_redis_check(n3, sizeof(n3), 1, s1) == 0,
          "ttl nonce rejected before expiry");
#ifdef _WIN32
    Sleep(1500);
#else
    usleep(1500000);
#endif
    CHECK(aick_replay_redis_check(n3, sizeof(n3), 1, s1) == 1,
          "ttl nonce accepted after expiry");

    /* Invalid input fails closed. */
    CHECK(aick_replay_redis_check(NULL, 32, 0, s1) == 0,
          "NULL nonce rejected");
    CHECK(aick_replay_redis_check(n1, 0, 0, s1) == 0,
          "empty nonce rejected");

    if (opts.password != NULL && opts.password[0] != '\0') {
        AICK_REPLAY_REDIS_OPTS bad_opts = opts;
        AICK_REPLAY_REDIS_STORE *bad;
        bad_opts.password = "wrong-password";
        bad = aick_replay_redis_new_ex(&bad_opts);
        CHECK(bad != NULL, "wrong-password store constructs");
        CHECK(bad == NULL || aick_replay_redis_check(n1, sizeof(n1), 0, bad) == 0,
              "wrong password fails closed");
        aick_replay_redis_free(bad);
    }

#ifndef _WIN32
    {
        unsigned char race_nonce[32];
        pthread_t threads[8];
        redis_thread_arg args[8];
        int winners = 0;
        memset(race_nonce, 0x55, sizeof(race_nonce));
        for (int i = 0; i < 8; i++) {
            args[i].store = s1;
            args[i].nonce = race_nonce;
            args[i].rc = -1;
            (void)pthread_create(&threads[i], NULL, redis_thread_worker, &args[i]);
        }
        for (int i = 0; i < 8; i++) {
            (void)pthread_join(threads[i], NULL);
            if (args[i].rc == 1)
                winners++;
        }
        CHECK(winners == 1, "exactly one thread wins concurrent Redis add");
    }
#endif

    aick_replay_redis_free(s1);
    aick_replay_redis_free(s2);
    aick_replay_redis_free(NULL);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
