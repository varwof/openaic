#!/bin/sh
# ci/asan.sh — build patched OpenSSL with ASan+UBSan and run the AIC tests.
set -eu

cd "$(dirname "$0")/.."
OPENSSL_VERSION="$(sed -n 's/^OPENSSL_VERSION[[:space:]]*:=[[:space:]]*//p' config.mk)"
OPENSSL_TARBALL="${OPENSSL_TARBALL:-openssl-${OPENSSL_VERSION}.tar.gz}"
OPENSSL_URL_BASE="${OPENSSL_URL_BASE:-https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}}"
PATCH_FILE="${PATCH_FILE:-$(sed -n 's/^PATCH_FILE[[:space:]]*:=[[:space:]]*//p' config.mk)}"

ASAN_DIR="${ASAN_DIR:-$PWD/build/asan}"
ASAN_OSSL="$ASAN_DIR/openssl"
TOPDIR="$PWD"

if [ ! -f "$OPENSSL_TARBALL" ]; then
    echo "==> fetching $OPENSSL_TARBALL"
    curl -fL -o "$OPENSSL_TARBALL" "$OPENSSL_URL_BASE/$OPENSSL_TARBALL"
fi

rm -rf "$ASAN_DIR/bin"
mkdir -p "$ASAN_DIR/bin"
if [ ! -f "$ASAN_OSSL/libcrypto-aic.a" ] || [ "$TOPDIR/$PATCH_FILE" -nt "$ASAN_OSSL/libcrypto-aic.a" ]; then
    rm -rf "$ASAN_OSSL"
    mkdir -p "$ASAN_OSSL"
    tar -xzf "$OPENSSL_TARBALL" -C "$ASAN_OSSL" --strip-components=1
    (cd "$ASAN_OSSL" && patch -p1 < "$TOPDIR/$PATCH_FILE")

    echo "==> configuring sanitizer OpenSSL build"
    (cd "$ASAN_OSSL" && ./Configure enable-unit-test no-shared no-asm \
        enable-asan enable-ubsan -fPIC >/dev/null)
    echo "==> building sanitizer OpenSSL libs"
    make -C "$ASAN_OSSL" -j1 build_libs >/dev/null
fi

if [ ! -d test/vectors/out ]; then
    echo "==> generating test vectors"
    (cd test/vectors && go mod tidy && go run . -out out/)
fi

CC="${CC:-cc}"
SAN="-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer"
INC="-Ilib -Ilib/cjson -Isrc -I$ASAN_OSSL/include"
LIB="-L$ASAN_OSSL -lssl-aic -lcrypto-aic -ldl -pthread -lm"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1:halt_on_error=1}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"

echo "==> building and running ASan/UBSan AIC tests"
$CC $SAN $INC -o "$ASAN_DIR/bin/aic_ext_test" test/aic_ext_test.c \
    lib/openaic.c lib/cjson/cJSON.c $LIB
"$ASAN_DIR/bin/aic_ext_test" test/vectors/out

$CC $SAN $INC -o "$ASAN_DIR/bin/aic_chain_test" test/aic_chain_test.c \
    lib/openaic.c lib/cjson/cJSON.c $LIB
"$ASAN_DIR/bin/aic_chain_test" test/vectors/out

$CC $SAN $INC -o "$ASAN_DIR/bin/aic_tls_test" test/aic_tls_test.c $LIB
"$ASAN_DIR/bin/aic_tls_test" test/vectors/out

$CC $SAN $INC -o "$ASAN_DIR/bin/aic_pqc_tls_test" test/aic_pqc_tls_test.c $LIB
"$ASAN_DIR/bin/aic_pqc_tls_test" test/vectors/out

$CC $SAN $INC -o "$ASAN_DIR/bin/aic_cross_language_test" \
    test/aic_cross_language_test.c lib/cjson/cJSON.c $LIB
"$ASAN_DIR/bin/aic_cross_language_test" test/cross_language

$CC $SAN $INC -o "$ASAN_DIR/bin/replay_store_test" test/replay_store_test.c \
    src/aick_replay_file.c $LIB
"$ASAN_DIR/bin/replay_store_test"

$CC $SAN $INC -o "$ASAN_DIR/bin/replay_cache_test" test/replay_cache_test.c \
    $LIB
"$ASAN_DIR/bin/replay_cache_test"

$CC $SAN $INC -o "$ASAN_DIR/bin/aic_lifecycle_test" test/aic_lifecycle_test.c $LIB
"$ASAN_DIR/bin/aic_lifecycle_test" test/vectors/out

$CC $SAN $INC -o "$ASAN_DIR/bin/principal_store_test" test/principal_store_test.c \
    src/aick_principal.c $LIB
"$ASAN_DIR/bin/principal_store_test" test/vectors/out

echo ">> ASan/UBSan AIC tests OK"
