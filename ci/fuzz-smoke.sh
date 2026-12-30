#!/bin/sh
# ci/fuzz-smoke.sh — short libFuzzer/ASan/UBSan smoke run for AIC parsing.
set -eu

cd "$(dirname "$0")/.."
ASAN_OSSL="${ASAN_DIR:-$PWD/build/asan}/openssl"

if [ ! -f "$ASAN_OSSL/libcrypto-aic.a" ]; then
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
mkdir -p "$FUZZ_DIR"

build_and_run() {
    name="$1"; src="$2"; seed_file="$3"; seed_content="$4"
    clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
        -I"$ASAN_OSSL/include" -o "$FUZZ_DIR/$name" "$src" \
        -L"$ASAN_OSSL" -lssl-aic -lcrypto-aic -ldl -pthread -lm
    mkdir -p "$FUZZ_DIR/corpus-$name"
    if [ -n "$seed_file" ] && [ -f "$seed_file" ]; then
        cp "$seed_file" "$FUZZ_DIR/corpus-$name/seed"
    elif [ -n "$seed_content" ]; then
        printf '%s\n' "$seed_content" > "$FUZZ_DIR/corpus-$name/seed"
    fi
    ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:halt_on_error=1}" \
    UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}" \
        "$FUZZ_DIR/$name" -runs="${FUZZ_RUNS:-2000}" -max_len=4096 \
        "$FUZZ_DIR/corpus-$name" >"$FUZZ_DIR/$name.log" 2>&1 || {
        tail -40 "$FUZZ_DIR/$name.log"
        exit 1
    }
    echo ">> $name OK ($(tail -1 "$FUZZ_DIR/$name.log"))"
}

build_and_run aic_parse_fuzz fuzz/aic_parse_fuzz.c \
    test/vectors/out/aic.der ""
build_and_run aic_v2i_fuzz fuzz/aic_v2i_fuzz.c \
    "" "agentId=a
principalUid=acme:alice:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
if command -v openssl >/dev/null 2>&1; then
    openssl x509 -in test/vectors/out/aic-good.pem -outform DER \
        -out "$FUZZ_DIR/aic-good.der" 2>/dev/null || true
fi
build_and_run aic_x509_fuzz fuzz/aic_x509_fuzz.c \
    "$FUZZ_DIR/aic-good.der" ""

echo ">> AIC fuzz smoke OK"
