/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests for the in-process AIC replay cache (hash table, TTL, bound,
 * and concurrent check-and-insert).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/aic.h>

#ifdef _WIN32
# include <windows.h>
typedef HANDLE replay_thread_t;
typedef DWORD (WINAPI *replay_thread_fn)(LPVOID);
static void replay_sleep_seconds(unsigned int seconds)
{
    Sleep(seconds * 1000U);
}
static int replay_start_thread(replay_thread_t *t, replay_thread_fn fn,
                               void *arg)
{
    *t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    return *t != NULL;
}
static void replay_join_thread(replay_thread_t t)
{
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}
#else
# include <pthread.h>
# include <unistd.h>
typedef pthread_t replay_thread_t;
typedef void *(*replay_thread_fn)(void *);
static void replay_sleep_seconds(unsigned int seconds)
{
    sleep(seconds);
}
static int replay_start_thread(replay_thread_t *t, replay_thread_fn fn,
                               void *arg)
{
    return pthread_create(t, NULL, fn, arg) == 0;
}
static void replay_join_thread(replay_thread_t t)
{
    (void)pthread_join(t, NULL);
}
#endif

static int failures = 0;
#define CHECK(c, m) do { \
    if (c) { printf("ok:   %s\n", m); } \
    else { printf("FAIL: %s (%s:%d)\n", m, __FILE__, __LINE__); failures++; } \
} while (0)

static void make_nonce(unsigned char nonce[32], unsigned int v)
{
    memset(nonce, 0, 32);
    nonce[0] = (unsigned char)(v >> 24);
    nonce[1] = (unsigned char)(v >> 16);
    nonce[2] = (unsigned char)(v >> 8);
    nonce[3] = (unsigned char)v;
}

#ifndef _WIN32
typedef struct {
    AIC_REPLAY_CTX *ctx;
    const unsigned char *nonce;
    int result;
} replay_thread_arg;

static void *replay_worker(void *p)
{
    replay_thread_arg *a = p;

    a->result = AIC_replay_check(a->ctx, a->nonce, 32);
    return NULL;
}
#else
typedef struct {
    AIC_REPLAY_CTX *ctx;
    const unsigned char *nonce;
    int result;
} replay_thread_arg;

static DWORD WINAPI replay_worker(LPVOID p)
{
    replay_thread_arg *a = p;

    a->result = AIC_replay_check(a->ctx, a->nonce, 32);
    return 0;
}
#endif

int main(void)
{
    AIC_REPLAY_CTX *ctx;
    unsigned char n1[32], n2[32], n3[32], x[32];
    unsigned int i;
    const unsigned int max_entries = 65536U;

    make_nonce(n1, 1);
    make_nonce(n2, 2);
    make_nonce(n3, 3);
    make_nonce(x, 0xdeadbeefU);

    CHECK(AIC_replay_check(NULL, n1, 32) == 0, "rejects NULL ctx");
    ctx = AIC_replay_new();
    CHECK(ctx != NULL, "alloc replay ctx");
    if (ctx == NULL)
        return 1;
    CHECK(AIC_replay_check(ctx, NULL, 32) == 0, "rejects NULL nonce");
    CHECK(AIC_replay_check(ctx, n1, 0) == 0, "rejects empty nonce");
    CHECK(AIC_replay_check(ctx, n1, 31) == 0, "rejects short nonce");
    CHECK(AIC_replay_check(ctx, n1, 33) == 0, "rejects long nonce");

    CHECK(AIC_replay_check(ctx, n1, 32) == 1, "first nonce accepted");
    CHECK(AIC_replay_check(ctx, n1, 32) == 0, "duplicate nonce rejected");
    CHECK(AIC_replay_check(ctx, n2, 32) == 1, "second nonce accepted");
    CHECK(AIC_replay_check(ctx, n2, 32) == 0, "second duplicate rejected");
    CHECK(AIC_replay_check(ctx, n3, 32) == 1, "third nonce accepted");
    CHECK(AIC_replay_check(ctx, n1, 32) == 0, "earlier nonce still rejected");
    AIC_replay_free(ctx);

    /* TTL expiry */
    ctx = AIC_replay_new();
    CHECK(ctx != NULL, "alloc TTL replay ctx");
    if (ctx != NULL) {
        AIC_replay_set_ttl(ctx, 1);
        CHECK(AIC_replay_check(ctx, n1, 32) == 1, "TTL nonce accepted");
        CHECK(AIC_replay_check(ctx, n1, 32) == 0,
              "TTL nonce rejected before expiry");
        replay_sleep_seconds(2);
        CHECK(AIC_replay_check(ctx, n1, 32) == 1,
              "TTL nonce accepted after expiry");
        CHECK(AIC_replay_check(ctx, n1, 32) == 0,
              "TTL nonce rejected after reinsert");
        AIC_replay_free(ctx);
    }

    /* Bounded table fails closed, then reclaims expired entries */
    ctx = AIC_replay_new();
    CHECK(ctx != NULL, "alloc bound replay ctx");
    if (ctx != NULL) {
        int all_ok = 1;
        for (i = 0; i < max_entries; i++) {
            make_nonce(n1, i);
            if (AIC_replay_check(ctx, n1, 32) != 1) {
                all_ok = 0;
                break;
            }
        }
        CHECK(all_ok, "accepts 65536 unique nonces");
        CHECK(AIC_replay_check(ctx, x, 32) == 0,
              "rejects new nonce at bound");
        CHECK(AIC_replay_check(ctx, n1, 32) == 0,
              "rejects duplicate at bound");
        AIC_replay_set_ttl(ctx, 1);
        CHECK(AIC_replay_check(ctx, x, 32) == 1,
              "reclaims expired entries at bound");
        CHECK(AIC_replay_check(ctx, x, 32) == 0,
              "reinserted nonce rejected");
        AIC_replay_free(ctx);
    }

    /* Concurrent check-and-insert accepts exactly one caller */
    ctx = AIC_replay_new();
    CHECK(ctx != NULL, "alloc concurrent replay ctx");
    if (ctx != NULL) {
        replay_thread_t threads[8];
        replay_thread_arg args[8];
        int started = 0;
        int winners = 0;

        for (i = 0; i < 8; i++) {
            args[i].ctx = ctx;
            args[i].nonce = n1;
            args[i].result = -1;
            if (replay_start_thread(&threads[i], replay_worker, &args[i]))
                started++;
        }
        CHECK(started == 8, "started 8 replay threads");
        for (i = 0; i < 8; i++)
            replay_join_thread(threads[i]);
        for (i = 0; i < 8; i++) {
            if (args[i].result == 1)
                winners++;
        }
        CHECK(winners == 1, "exactly one thread wins concurrent replay add");
        AIC_replay_free(ctx);
    }

    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
