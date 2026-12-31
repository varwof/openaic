#!/bin/sh
# ci/coverage-smoke.sh — gcov coverage smoke for the OpenSSL-free CLC core.
set -eu
cd "$(dirname "$0")/.."
ROOT="$PWD"
COV="$ROOT/build/coverage"
CC="${CC:-gcc}"
rm -rf "$COV"
mkdir -p "$COV"
"$CC" --coverage -O0 -g -Iclc -Ilib/cjson \
    -o "$COV/clc_test" test/clc_test.c clc/clc.c clc/jcs.c lib/cjson/cJSON.c -lm
"$CC" --coverage -O0 -g -Iclc -Ilib/cjson \
    -o "$COV/clc_vectors" test/clc_vectors.c clc/clc.c clc/jcs.c lib/cjson/cJSON.c -lm
"$COV/clc_test" >/dev/null
"$COV/clc_vectors" >/dev/null
(
    cd "$ROOT"
    gcov -b -c -o build/coverage \
        build/coverage/clc_test-clc.gcda \
        build/coverage/clc_vectors-clc.gcda \
        > "$COV/coverage-summary.txt" 2>&1
)
mv -f "$ROOT"/*.gcov "$COV"/ 2>/dev/null || true
grep -E "Lines executed" "$COV/coverage-summary.txt" | tail -6
echo ">> coverage summary at $COV/coverage-summary.txt"
