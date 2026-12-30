/*
 * SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests for aick_nonce_file_check_add: single-process add/replay and
 * multi-process contention on the same nonce store.
 */
#include "aick_nonce_file.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
# include <process.h>
#else
# include <sys/wait.h>
# include <unistd.h>
#endif

static const char *test_path = "openaic-nonce-file-test.tmp";
static int failures = 0;

#define CHECK(cond, msg) do { \
    if (cond) { printf("ok:   %s\n", msg); } \
    else { printf("FAIL: %s\n", msg); failures++; } \
} while (0)

static int child_add(const char *path)
{
    char reason[256];
    int rc = aick_nonce_file_check_add(path, "race-nonce", reason,
                                       sizeof(reason));
    return rc == 0 ? 0 : 2;
}

int main(int argc, char **argv)
{
    if (argc > 2 && strcmp(argv[1], "child") == 0)
        return child_add(argv[2]);

    char reason[256];
    remove(test_path);

    CHECK(aick_nonce_file_check_add(test_path, "nonce-1", reason,
                                    sizeof(reason)) == 0,
          "first nonce accepted");
    CHECK(aick_nonce_file_check_add(test_path, "nonce-1", reason,
                                    sizeof(reason)) == 1 &&
          strstr(reason, "replayed") != NULL,
          "duplicate nonce rejected");
    CHECK(aick_nonce_file_check_add(test_path, "nonce-2", reason,
                                    sizeof(reason)) == 0,
          "second nonce accepted");
    CHECK(aick_nonce_file_check_add(test_path, "bad\nnonce", reason,
                                    sizeof(reason)) == 1,
          "newline in nonce rejected");
    CHECK(aick_nonce_file_check_add(NULL, "x", reason,
                                    sizeof(reason)) == 1,
          "NULL path rejected");
    remove(test_path);

    const int nchildren = 8;
    int seen_ok = 0;
#ifdef _WIN32
    for (int i = 0; i < nchildren; i++) {
        const char *args[4];
        args[0] = argv[0];
        args[1] = "child";
        args[2] = test_path;
        args[3] = NULL;
        intptr_t pid = _spawnv(_P_WAIT, argv[0], args);
        if (pid == 0) seen_ok++;
    }
#else
    for (int i = 0; i < nchildren; i++) {
        pid_t pid = fork();
        if (pid == 0)
            _exit(child_add(test_path));
        if (pid > 0) {
            int status = 0;
            if (waitpid(pid, &status, 0) > 0 &&
                WIFEXITED(status) && WEXITSTATUS(status) == 0)
                seen_ok++;
        }
    }
#endif
    CHECK(seen_ok == 1, "exactly one process wins concurrent nonce add");
    CHECK(aick_nonce_file_check_add(test_path, "race-nonce", reason,
                                    sizeof(reason)) == 1,
          "concurrently added nonce persists");
    remove(test_path);

    printf("nonce_file_test: %d failure(s)\n", failures);
    return failures == 0 ? 0 : 1;
}
