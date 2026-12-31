#!/bin/sh
# ci/sqlite-replay-asan.sh — ASan/UBSan smoke for the SQLite replay store.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
cc -Wall -Wextra -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Iexamples -o build/replay_sqlite_asan_test \
    test/replay_sqlite_test.c examples/replay_store_sqlite.c -lsqlite3 -pthread
ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1:halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    ./build/replay_sqlite_asan_test
