#!/bin/sh
# ci/win-cross-build.sh — cross-compile patched OpenSSL + AIC tests for
# Windows x86_64 with mingw-w64 (preview; not an MSVC build).
set -eu

cd "$(dirname "$0")/.."
TOP="$PWD"
MINGW_PREFIX="${MINGW_PREFIX:-x86_64-w64-mingw32-}"
CC="${MINGW_PREFIX}gcc"
BUILD="${WIN_BUILD_DIR:-$TOP/build/win-cross}"
OSSL="$BUILD/openssl"
BIN="$BUILD/bin"

command -v "$CC" >/dev/null 2>&1 || {
    echo "ERROR: $CC not found (install mingw-w64)" >&2
    exit 1
}
if [ ! -f "$TOP/openssl-3.5.10.tar.gz" ]; then
    echo "ERROR: missing OpenSSL tarball; run make fetch first" >&2
    exit 1
fi

rm -rf "$BUILD"
mkdir -p "$OSSL" "$BIN"
tar -xzf "$TOP/openssl-3.5.10.tar.gz" -C "$OSSL" --strip-components=1
(cd "$OSSL" && patch -p1 < "$TOP/patch/openssl-3.5.10-aic.patch" >/dev/null)
(cd "$OSSL" && ./Configure mingw64 no-shared no-asm enable-unit-test \
    --cross-compile-prefix="$MINGW_PREFIX" >/dev/null)
make -C "$OSSL" -j1 build_libs >/dev/null

CFLAGS="-I$OSSL/include -Isrc -Ilib -Ilib/cjson -Wall -Wextra -O2 -static"
LIBS="-L$OSSL -lssl-aic -lcrypto-aic -lws2_32 -lcrypt32 -lbcrypt -luserenv -lole32 -ladvapi32 -lgdi32 -lwsock32"

$CC $CFLAGS -o "$BIN/aic_ext_test.exe" test/aic_ext_test.c \
    lib/openaic.c lib/cjson/cJSON.c $LIBS
for t in aic_chain_test aic_tls_test aic_pqc_tls_test aic_lifecycle_test; do
    $CC $CFLAGS -o "$BIN/$t.exe" "test/$t.c" $LIBS
done
$CC $CFLAGS -o "$BIN/principal_store_test.exe" test/principal_store_test.c \
    src/aick_principal.c $LIBS
$CC $CFLAGS -o "$BIN/replay_store_test.exe" test/replay_store_test.c \
    src/aick_replay_file.c $LIBS

echo ">> Windows x86_64 MinGW cross-build OK ($BIN)"
echo "   copy $BIN + test/vectors/out to a Windows host to run the .exe tests"
