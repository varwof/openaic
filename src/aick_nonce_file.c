/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof) */

#include "aick_nonce_file.h"

#include <stdio.h>
#include <string.h>

#if (defined(__unix__) || defined(__APPLE__)) && !defined(_WIN32)
#include <sys/file.h>
#include <unistd.h>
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
#if (defined(__unix__) || defined(__APPLE__)) && !defined(_WIN32)
    (void)flock(fileno(f), LOCK_EX);
#endif
    rewind(f);
    char line[1024];
    while (fgets(line, sizeof line, f) != NULL) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (strcmp(line, nonce) == 0) {
#if (defined(__unix__) || defined(__APPLE__)) && !defined(_WIN32)
            (void)flock(fileno(f), LOCK_UN);
#endif
            fclose(f);
            if (reason && rn)
                snprintf(reason, rn, "nonce replayed (first used earlier)");
            return 1;
        }
    }
    if (fseek(f, 0, SEEK_END) != 0 || fputs(nonce, f) == EOF ||
        fputc('\n', f) == EOF || fflush(f) != 0) {
#if (defined(__unix__) || defined(__APPLE__)) && !defined(_WIN32)
        (void)flock(fileno(f), LOCK_UN);
#endif
        fclose(f);
        if (reason && rn) snprintf(reason, rn, "nonce store: write failed");
        return 1;
    }
#if (defined(__unix__) || defined(__APPLE__)) && !defined(_WIN32)
    (void)flock(fileno(f), LOCK_UN);
#endif
    fclose(f);
    return 0;
}

int aick_nonce_file_cb(const char *nonce, char *reason, size_t rn, void *ud) {
    return aick_nonce_file_check_add((const char *)ud, nonce, reason, rn);
}
