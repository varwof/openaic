/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "aick_replay_file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

struct aick_replay_file_store_st {
    char *dir;
};

AICK_REPLAY_FILE_STORE *aick_replay_file_new(const char *dir)
{
    AICK_REPLAY_FILE_STORE *s;
    struct stat st;

    if (dir == NULL || dir[0] == '\0')
        return NULL;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return NULL;
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return NULL;
    s = calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    s->dir = strdup(dir);
    if (s->dir == NULL) {
        free(s);
        return NULL;
    }
    return s;
}

void aick_replay_file_free(AICK_REPLAY_FILE_STORE *store)
{
    if (store == NULL)
        return;
    free(store->dir);
    free(store);
}

int aick_replay_file_check(const unsigned char *nonce, size_t nonce_len,
                           uint32_t ttl_seconds, void *arg)
{
    static const char hex[] = "0123456789abcdef";
    AICK_REPLAY_FILE_STORE *s = arg;
    char *path;
    size_t i, hlen;
    int attempt;
    int ret = 0;

    if (s == NULL || s->dir == NULL || nonce == NULL
        || nonce_len == 0 || nonce_len > 128)
        return 0;
    hlen = nonce_len * 2;
    path = malloc(strlen(s->dir) + 1 + hlen + 1);
    if (path == NULL)
        return 0;
    snprintf(path, strlen(s->dir) + 1 + hlen + 1, "%s/", s->dir);
    {
        size_t off = strlen(path);
        for (i = 0; i < nonce_len; i++) {
            path[off + i * 2] = hex[nonce[i] >> 4];
            path[off + i * 2 + 1] = hex[nonce[i] & 0x0f];
        }
        path[off + hlen] = '\0';
    }

    for (attempt = 0; attempt < 2; attempt++) {
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd >= 0) {
            close(fd);
            ret = 1;
            break;
        }
        if (errno != EEXIST)
            break;
        {
            struct stat st;
            if (stat(path, &st) != 0) {
                if (errno == ENOENT)
                    continue; /* raced with expiry cleanup */
                break;
            }
            if (ttl_seconds > 0
                && (time_t)st.st_mtime + (time_t)ttl_seconds <= time(NULL)) {
                if (unlink(path) != 0 && errno != ENOENT)
                    break;
                continue;
            }
            /* Existing, non-expired nonce: replay. */
            break;
        }
    }
    free(path);
    return ret;
}
