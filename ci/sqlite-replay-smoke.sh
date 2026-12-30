#!/bin/sh
# ci/sqlite-replay-smoke.sh — compile and run the reference SQLite replay store.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
cc -Wall -Wextra -O2 -Iexamples -o build/replay_sqlite_test \
    test/replay_sqlite_test.c examples/replay_store_sqlite.c -lsqlite3
./build/replay_sqlite_test
