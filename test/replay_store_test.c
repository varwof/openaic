/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests the reference file-backed replay store with AIC_replay_set_store().
 */
#if !defined(_WIN32)
# define _GNU_SOURCE
# include <unistd.h>
# include <dirent.h>
#else
# include <process.h>
# include <windows.h>
# include <direct.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/aic.h>
#include "aick_replay_file.h"

static int failures = 0;
#define CHECK(c,m) do{ if(c){printf("ok:   %s\n",m);} else {printf("FAIL: %s\n",m); failures++;} }while(0)

#ifdef _WIN32
static void cleanup_dir(const char *dir)
{
    char pat[1024], path[1024];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    snprintf(pat, sizeof(pat), "%s\\*", dir);
    h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(fd.cFileName, ".") == 0
                || strcmp(fd.cFileName, "..") == 0)
                continue;
            snprintf(path, sizeof(path), "%s\\%s", dir, fd.cFileName);
            DeleteFileA(path);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(dir);
}
#else
static void cleanup_dir(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    char path[1024];
    if (d == NULL)
        return;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        unlink(path);
    }
    closedir(d);
    rmdir(dir);
}
#endif

int main(void)
{
#ifdef _WIN32
    char tmpl[128];
    char *dir;
    snprintf(tmpl, sizeof(tmpl), "openaic-replay-%ld", (long)_getpid());
    dir = tmpl;
    _mkdir(dir);
#else
    char tmpl[] = "/tmp/openaic-replay-XXXXXX";
    char *dir = mkdtemp(tmpl);
#endif
    unsigned char n1[32], n2[32];
    AICK_REPLAY_FILE_STORE *store;
    AIC_REPLAY_CTX *r1, *r2, *r3;

    memset(n1, 0x11, sizeof(n1));
    memset(n2, 0x22, sizeof(n2));
#ifndef _WIN32
    CHECK(dir != NULL, "mkdtemp replay dir");
    if (dir == NULL)
        return 1;
#endif
    store = aick_replay_file_new(dir);
    CHECK(store != NULL, "create file replay store");
    CHECK(aick_replay_file_new(NULL) == NULL, "store rejects NULL dir");

    r1 = AIC_replay_new();
    CHECK(AIC_replay_set_store(r1, aick_replay_file_check, store) == 1,
          "attach file store to replay ctx");
    CHECK(AIC_replay_check(r1, n1, sizeof(n1)) == 1, "first nonce accepted");
    CHECK(AIC_replay_check(r1, n1, sizeof(n1)) == 0, "same nonce rejected");

    /* New AIC_REPLAY_CTX sharing the directory sees the stored nonce. */
    r2 = AIC_replay_new();
    AIC_replay_set_store(r2, aick_replay_file_check, store);
    CHECK(AIC_replay_check(r2, n1, sizeof(n1)) == 0,
          "stored nonce rejected across replay contexts");

    /* TTL expiry via the callback's ttl argument. */
    r3 = AIC_replay_new();
    AIC_replay_set_ttl(r3, 1);
    AIC_replay_set_store(r3, aick_replay_file_check, store);
    CHECK(AIC_replay_check(r3, n2, sizeof(n2)) == 1, "TTL nonce first accepted");
    CHECK(AIC_replay_check(r3, n2, sizeof(n2)) == 0, "TTL nonce rejected before expiry");
#ifdef _WIN32
    Sleep(2000);
#else
    sleep(2);
#endif
    CHECK(AIC_replay_check(r3, n2, sizeof(n2)) == 1, "TTL nonce accepted after expiry");

    AIC_replay_free(r1);
    AIC_replay_free(r2);
    AIC_replay_free(r3);
    aick_replay_file_free(store);
    cleanup_dir(dir);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
