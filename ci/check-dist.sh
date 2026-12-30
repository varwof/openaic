#!/bin/sh
# ci/check-dist.sh — verify the SDK distribution archive and consumer build.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."
. "$SCRIPT_DIR/sha256-compat.sh"
TOP="$PWD"
VERSION="${OPENAIC_VERSION:-$(sed -n 's/^OPENAIC_VERSION[[:space:]]*?*=[[:space:]]*//p' config.mk)}"
DIST_TAG="${DIST_TAG:-}"
TAR="$TOP/build/dist/openaic-${VERSION}${DIST_TAG}.tar.gz"
SHA="$TAR.sha256"

if [ ! -f "$TAR" ]; then
    echo "ERROR: missing $TAR (run make dist-sdk)" >&2
    exit 1
fi
(cd "$(dirname "$TAR")" && sha256_check "$(basename "$SHA")")

CHECK="$TOP/build/dist-check"
rm -rf "$CHECK"
mkdir -p "$CHECK"
tar -xzf "$TAR" -C "$CHECK"

if [ "$(uname -s)" = "Darwin" ]; then
    LIB_FILES="lib64/libopenaic.0.dylib lib64/libopenaic-clc.0.dylib lib64/libopenaic-cjson.0.dylib lib64/libssl-aic.3.dylib lib64/libcrypto-aic.3.dylib"
else
    LIB_FILES="lib64/libopenaic.so.0 lib64/libopenaic-clc.so.0 lib64/libopenaic-cjson.so.0 lib64/libssl-aic.so.3 lib64/libcrypto-aic.so.3"
fi

for f in \
    include/openssl/aic.h \
    include/openaic/openaic.h \
    include/openaic/clc.h \
    $LIB_FILES \
    lib64/pkgconfig/openaic.pc \
    lib64/cmake/openaic/openaicConfig.cmake \
    bin/openaic-tool \
    share/doc/openaic/LICENSE \
    share/doc/openaic/SBOM.json \
    share/doc/openaic/BUILD-INFO.txt; do
    if [ ! -e "$CHECK/$f" ]; then
        echo "ERROR: dist archive missing $f" >&2
        exit 1
    fi
done

grep -q '"bomFormat": "CycloneDX"' "$CHECK/share/doc/openaic/SBOM.json"
grep -q '"name": "openaic"' "$CHECK/share/doc/openaic/SBOM.json"
grep -q 'openssl_baseline: ' "$CHECK/share/doc/openaic/BUILD-INFO.txt"
if ! grep -q '^prefix=/usr/local/openaic$' "$CHECK/lib64/pkgconfig/openaic.pc"; then
    echo "ERROR: openaic.pc does not use relocatable /usr/local prefix" >&2
    exit 1
fi
if grep -q "$TOP" "$CHECK/lib64/pkgconfig/openaic.pc" \
    "$CHECK/lib64/cmake/openaic/openaicConfig.cmake"; then
    echo "ERROR: dist metadata contains build-tree path" >&2
    exit 1
fi

cat > "$CHECK/consumer.c" <<'C'
#include <stdio.h>
#include <openssl/aic.h>
#include <openaic/openaic.h>
#include <openaic/clc.h>
int main(void) {
    printf("%s\n%s\n", X509_verify_cert_error_string(X509_V_ERR_AIC_MISSING),
           CLC_REVISION_STRING);
    return 0;
}
C

cc -o "$CHECK/consumer" "$CHECK/consumer.c" \
    -I"$CHECK/include" -I"$CHECK/include/openaic" -DAICK_HAVE_OPENSSL \
    -L"$CHECK/lib64" -Wl,-rpath,"$CHECK/lib64" \
    -lopenaic -lopenaic-clc -lopenaic-cjson -lssl-aic -lcrypto-aic -lm
"$CHECK/consumer" > "$CHECK/consumer.out"
grep -q "AIC extension required but missing" "$CHECK/consumer.out"
grep -q "CLC-1.20" "$CHECK/consumer.out"

if command -v cmake >/dev/null 2>&1; then
    cat > "$CHECK/CMakeLists.txt" <<'CM'
cmake_minimum_required(VERSION 3.16)
project(c C)
find_package(openaic CONFIG REQUIRED PATHS "${OPENAIC_CMAKE_DIR}" NO_DEFAULT_PATH)
add_executable(c consumer.c)
target_link_libraries(c PRIVATE openaic::openaic openaic::openaic-clc
    openaic::openaic-cjson openaic::ssl openaic::crypto)
CM
    cmake -S "$CHECK" -B "$CHECK/cmake-build" \
        -DOPENAIC_CMAKE_DIR="$CHECK/lib64/cmake/openaic" >"$CHECK/cmake.log" 2>&1 || {
        tail -40 "$CHECK/cmake.log"; exit 1; }
    cmake --build "$CHECK/cmake-build" >>"$CHECK/cmake.log" 2>&1 || {
        tail -40 "$CHECK/cmake.log"; exit 1; }
    "$CHECK/cmake-build/c" > "$CHECK/cmake-consumer.out"
    grep -q "CLC-1.20" "$CHECK/cmake-consumer.out"
fi

echo ">> SDK dist archive check OK ($(basename "$TAR"))"
