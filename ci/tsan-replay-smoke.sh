#!/bin/sh
# ci/tsan-replay-smoke.sh — ThreadSanitizer smoke for the Redis replay store.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
cc -Wall -Wextra -Werror -g -O1 -fsanitize=thread -fno-omit-frame-pointer \
    -Isrc -o build/replay_redis_tsan \
    test/replay_redis_test.c src/aick_replay_redis.c -lssl -lcrypto -pthread

PORT=16383
READY=build/redis-tsan.ready
LOG=build/redis-tsan-server.log
rm -f "$READY" "$LOG"
python3 test/redis_mock_server.py --port "$PORT" --ready-file "$READY" \
    >"$LOG" 2>&1 &
SERVER=$!
cleanup() {
    kill "$SERVER" 2>/dev/null || true
    wait "$SERVER" 2>/dev/null || true
    rm -f "$READY"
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

if setarch "$(uname -m)" -R true 2>/dev/null; then
    setarch "$(uname -m)" -R env TSAN_OPTIONS="halt_on_error=1:exitcode=66" \
        ./build/replay_redis_tsan 127.0.0.1 "$PORT"
else
    TSAN_OPTIONS="halt_on_error=1:exitcode=66" \
        ./build/replay_redis_tsan 127.0.0.1 "$PORT"
fi
