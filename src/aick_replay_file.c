/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 */
#include "aick_replay_file.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
# include <direct.h>
# include <fcntl.h>
# include <io.h>
# define AICK_OPEN _open
# define AICK_CLOSE _close
# define AICK_STAT _stat
# define AICK_UNLINK _unlink
# define AICK_MKDIR(p) _mkdir(p)
# define AICK_STAT_ISDIR(st) (((st).st_mode & _S_IFMT) == _S_IFDIR)
# define AICK_STAT_TYPE struct _stat
# define AICK_OPEN_FLAGS (_O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY)
#else
# include <fcntl.h>
# include <sys/types.h>
# include <unistd.h>
# define AICK_OPEN open
# define AICK_CLOSE close
# define AICK_STAT stat
# define AICK_UNLINK unlink
# define AICK_MKDIR(p) mkdir((p), 0700)
# define AICK_STAT_ISDIR(st) S_ISDIR((st).st_mode)
# define AICK_STAT_TYPE struct stat
# define AICK_OPEN_FLAGS (O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC)
#endif

struct aick_replay_file_store_st {
    char *dir;
};

static char *dup_string(const char *s)
{
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    if (d != NULL)
        memcpy(d, s, n + 1);
    return d;
}

AICK_REPLAY_FILE_STORE *aick_replay_file_new(const char *dir)
{
    AICK_REPLAY_FILE_STORE *s;
    AICK_STAT_TYPE st;

    if (dir == NULL || dir[0] == '\0')
        return NULL;
    if (AICK_MKDIR(dir) != 0 && errno != EEXIST)
        return NULL;
    if (AICK_STAT(dir, &st) != 0 || !AICK_STAT_ISDIR(st))
        return NULL;
    s = calloc(1, sizeof(*s));
    if (s == NULL)
        return NULL;
    s->dir = dup_string(dir);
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
    snprintf(path, strlen(s->dir) + 1 + hlen + 1, "%s%c", s->dir,
             '/');
    {
        size_t off = strlen(path);
        for (i = 0; i < nonce_len; i++) {
            path[off + i * 2] = hex[nonce[i] >> 4];
            path[off + i * 2 + 1] = hex[nonce[i] & 0x0f];
        }
        path[off + hlen] = '\0';
    }

    for (attempt = 0; attempt < 2; attempt++) {
        int fd = AICK_OPEN(path, AICK_OPEN_FLAGS, 0600);
        if (fd >= 0) {
            AICK_CLOSE(fd);
            ret = 1;
            break;
        }
        if (errno != EEXIST)
            break;
        {
            AICK_STAT_TYPE st;
            if (AICK_STAT(path, &st) != 0) {
                if (errno == ENOENT)
                    continue; /* raced with expiry cleanup */
                break;
            }
            if (ttl_seconds > 0
                && (time_t)st.st_mtime + (time_t)ttl_seconds <= time(NULL)) {
                if (AICK_UNLINK(path) != 0 && errno != ENOENT)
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
