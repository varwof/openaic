#!/bin/sh
# ci/postgres-replay-smoke.sh — build and run the PostgreSQL replay store test
# against a live PostgreSQL server (PG_CONNINFO or default localhost service).
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libpq; then
    PQ_CFLAGS="$(pkg-config --cflags libpq)"
    PQ_LIBS="$(pkg-config --libs libpq)"
else
    PQ_CFLAGS="-I/usr/include/postgresql"
    PQ_LIBS="-lpq"
fi
# shellcheck disable=SC2086
cc -Wall -Wextra -Werror -O2 -Iexamples $PQ_CFLAGS -o build/replay_postgres_test \
    test/replay_postgres_test.c examples/replay_store_postgres.c $PQ_LIBS -pthread
./build/replay_postgres_test "${PG_CONNINFO:-host=127.0.0.1 port=5432 user=postgres password=testpass dbname=openaic_test}"
