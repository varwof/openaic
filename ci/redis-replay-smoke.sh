#!/bin/sh
# ci/redis-replay-smoke.sh — compile and run the reference Redis replay store
# against a live Redis server (REDIS_HOST/REDIS_PORT, default 127.0.0.1:6379).
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
cc -Wall -Wextra -Werror -O2 -Isrc -o build/replay_redis_test \
    test/replay_redis_test.c src/aick_replay_redis.c -lssl -lcrypto -pthread
./build/replay_redis_test "${REDIS_HOST:-127.0.0.1}" "${REDIS_PORT:-6379}"
