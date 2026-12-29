#!/bin/sh
# ci/fuzz-smoke.sh — short libFuzzer/ASan/UBSan smoke run for AIC DER parsing.
set -eu

cd "$(dirname "$0")/.."
ASAN_OSSL="${ASAN_DIR:-$PWD/build/asan}/openssl"

if [ ! -f "$ASAN_OSSL/libcrypto.a" ]; then
    echo "ERROR: sanitizer OpenSSL libs not found; run make test-asan first" >&2
    exit 1
fi
if ! command -v clang >/dev/null 2>&1; then
    echo ">> clang not found; skipping fuzz smoke"
    exit 0
fi
if [ ! -f test/vectors/out/aic.der ]; then
    echo "==> generating test vectors"
    (cd test/vectors && go mod tidy && go run . -out out/)
fi

FUZZ_DIR="$PWD/build/fuzz"
rm -rf "$FUZZ_DIR"
mkdir -p "$FUZZ_DIR/corpus"
cp test/vectors/out/aic.der "$FUZZ_DIR/corpus/aic.der"

clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
    -I"$ASAN_OSSL/include" -o "$FUZZ_DIR/aic_parse_fuzz" fuzz/aic_parse_fuzz.c \
    -L"$ASAN_OSSL" -lssl -lcrypto -ldl -pthread -lm

ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:halt_on_error=1}" \
UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
    "$FUZZ_DIR/aic_parse_fuzz" -runs="${FUZZ_RUNS:-2000}" -max_len=4096 \
    "$FUZZ_DIR/corpus" >"$FUZZ_DIR/fuzz.log" 2>&1 || {
    tail -40 "$FUZZ_DIR/fuzz.log"
    exit 1
}
echo ">> AIC parse fuzz smoke OK ($(tail -1 "$FUZZ_DIR/fuzz.log"))"
