#!/bin/sh
# ci/valgrind-smoke.sh — Valgrind memcheck over CLC and replay reference tests.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
command -v valgrind >/dev/null 2>&1 || {
    echo "ERROR: valgrind not installed" >&2
    exit 1
}

cc -Wall -Wextra -Werror -g -O1 -Iclc -Ilib/cjson \
    -o build/clc_vg_test test/clc_test.c clc/clc.c clc/jcs.c \
    lib/cjson/cJSON.c -lm
cc -Wall -Wextra -Werror -g -O1 -Isrc \
    -o build/replay_redis_vg_test \
    test/replay_redis_test.c src/aick_replay_redis.c -lssl -lcrypto -pthread
cc -Wall -Wextra -Werror -g -O1 -Iexamples \
    -o build/replay_sqlite_vg_test \
    test/replay_sqlite_test.c examples/replay_store_sqlite.c -lsqlite3 -pthread

VG="valgrind --error-exitcode=1 --leak-check=full --quiet"
$VG ./build/clc_vg_test >/dev/null

PORT=16385
READY=build/redis-valgrind.ready
LOG=build/redis-valgrind-server.log
rm -f "$READY" "$LOG"
python3 test/redis_mock_server.py --port "$PORT" --ready-file "$READY" \
    >"$LOG" 2>&1 &
SERVER=$!
cleanup() {
    kill "$SERVER" 2>/dev/null || true
    wait "$SERVER" 2>/dev/null || true
    rm -f "$READY"
    rm -f openaic-replay-sqlite-test.db openaic-replay-sqlite-test.db-wal \
        openaic-replay-sqlite-test.db-shm
}
trap cleanup EXIT INT TERM

i=0
while [ ! -f "$READY" ]; do
    i=$((i + 1))
    if [ "$i" -gt 100 ]; then
        echo "ERROR: Redis mock did not become ready" >&2
        exit 1
    fi
    sleep 0.1
done

$VG ./build/replay_redis_vg_test 127.0.0.1 "$PORT" >/dev/null
$VG ./build/replay_sqlite_vg_test >/dev/null
echo ">> Valgrind OK"
