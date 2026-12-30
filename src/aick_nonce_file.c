/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

#include "aick_nonce_file.h"

#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
# include <io.h>
# include <windows.h>
#elif defined(__unix__) || defined(__APPLE__)
# include <sys/file.h>
# include <unistd.h>
#endif

#if defined(_WIN32)
typedef struct {
    OVERLAPPED ov;
} nonce_lock_t;

static int nonce_lock_acquire(FILE *f, nonce_lock_t *lock) {
    HANDLE h = (HANDLE)_get_osfhandle(_fileno(f));
    if (h == INVALID_HANDLE_VALUE) return -1;
    memset(&lock->ov, 0, sizeof(lock->ov));
    if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD,
                    &lock->ov))
        return -1;
    return 0;
}

static void nonce_lock_release(FILE *f, nonce_lock_t *lock) {
    HANDLE h = (HANDLE)_get_osfhandle(_fileno(f));
    if (h != INVALID_HANDLE_VALUE)
        (void)UnlockFileEx(h, 0, MAXDWORD, MAXDWORD, &lock->ov);
}
#elif defined(__unix__) || defined(__APPLE__)
typedef struct {
    int unused;
} nonce_lock_t;

static int nonce_lock_acquire(FILE *f, nonce_lock_t *lock) {
    (void)lock;
    return flock(fileno(f), LOCK_EX);
}

static void nonce_lock_release(FILE *f, nonce_lock_t *lock) {
    (void)lock;
    (void)flock(fileno(f), LOCK_UN);
}
#else
typedef struct {
    int unused;
} nonce_lock_t;

static int nonce_lock_acquire(FILE *f, nonce_lock_t *lock) {
    (void)f;
    (void)lock;
    return 0;
}

static void nonce_lock_release(FILE *f, nonce_lock_t *lock) {
    (void)f;
    (void)lock;
}
#endif

int aick_nonce_file_check_add(const char *path, const char *nonce,
                              char *reason, size_t rn) {
    if (path == NULL || path[0] == '\0' || nonce == NULL || nonce[0] == '\0' ||
        strlen(nonce) >= 1023 || strchr(nonce, '\n') != NULL ||
        strchr(nonce, '\r') != NULL) {
        if (reason && rn) snprintf(reason, rn, "nonce store: invalid argument");
        return 1;
    }
    FILE *f = fopen(path, "a+");
    if (f == NULL) {
        if (reason && rn) snprintf(reason, rn, "nonce store: cannot open %s", path);
        return 1;
    }
    nonce_lock_t lock;
    if (nonce_lock_acquire(f, &lock) != 0) {
        if (reason && rn) snprintf(reason, rn, "nonce store: cannot lock %s", path);
        fclose(f);
        return 1;
    }
    rewind(f);
    char line[1024];
    while (fgets(line, sizeof line, f) != NULL) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (strcmp(line, nonce) == 0) {
            nonce_lock_release(f, &lock);
            fclose(f);
            if (reason && rn)
                snprintf(reason, rn, "nonce replayed (first used earlier)");
            return 1;
        }
    }
    if (fseek(f, 0, SEEK_END) != 0 || fputs(nonce, f) == EOF ||
        fputc('\n', f) == EOF || fflush(f) != 0) {
        nonce_lock_release(f, &lock);
        fclose(f);
        if (reason && rn) snprintf(reason, rn, "nonce store: write failed");
        return 1;
    }
    nonce_lock_release(f, &lock);
    fclose(f);
    return 0;
}

int aick_nonce_file_cb(const char *nonce, char *reason, size_t rn, void *ud) {
    return aick_nonce_file_check_add((const char *)ud, nonce, reason, rn);
}
