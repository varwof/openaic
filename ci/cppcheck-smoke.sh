#!/bin/sh
# ci/cppcheck-smoke.sh — cppcheck smoke on portable helper/replay/SQL sources.
set -eu
cd "$(dirname "$0")/.."
command -v cppcheck >/dev/null 2>&1 || {
    echo "ERROR: cppcheck not installed" >&2
    exit 1
}
cppcheck --enable=warning,performance,portability --error-exitcode=1 --quiet \
    --suppress=missingIncludeSystem \
    -Iclc -Ilib/cjson -Isrc -Iexamples \
    src/aick_digest.c src/aick_nonce_file.c src/aick_replay_file.c \
    src/aick_replay_redis.c src/aick_principal.c \
    examples/replay_store_sqlite.c examples/replay_store_postgres.c \
    examples/replay_store_mysql.c \
    test/nonce_file_test.c test/replay_store_test.c
echo ">> cppcheck OK"
