#!/bin/sh
# ci/build.sh — build OpenSSL 3.5.10 + AIC patch and run tests.
# Mirrors `make build test cross` for environments without make (or as a
# single step). Uses the SOCKS5 proxy when CONNECTION_PROXY is set.

set -eu

cd "$(dirname "$0")/.."
. ./config.mk

PROXY_OPT=""
if [ -n "${CONNECTION_PROXY:-}" ]; then
    PROXY_OPT="--socks5-hostname $CONNECTION_PROXY"
fi

echo "==> fetching OpenSSL $(OPENSSL_VERSION)"
[ -f "$OPENSSL_TARBALL" ] || curl -fL $PROXY_OPT -o "$OPENSSL_TARBALL" \
    "$OPENSSL_URL_BASE/$OPENSSL_TARBALL"

echo "==> extracting pristine tarball"
rm -rf "$PATCH_DIR"
mkdir -p "$PATCH_DIR"
tar -xzf "$OPENSSL_TARBALL" -C "$PATCH_DIR" --strip-components=1

echo "==> applying patch"
cd "$PATCH_DIR"
git apply "$OLDPWD/$PATCH_FILE" || patch -p1 < "$OLDPWD/$PATCH_FILE"
cd "$OLDPWD"

echo "==> configure & build"
cd "$PATCH_DIR"
./Configure $OPENSSL_CONFIGURE_ARGS
make -j1 build_libs build_apps
cd "$OLDPWD"

echo "==> openaic AIC tests"
mkdir -p test/vectors/out build
(cd test/vectors && go mod tidy && go run . -out out/)
"${CC:-cc}" -o build/openaic_json_test test/openaic_json_test.c lib/openaic.c lib/cjson/cJSON.c \
    -Ilib -Ilib/cjson -Wall -Wextra -O2
./build/openaic_json_test
"${CC:-cc}" -o build/aic_ext_test test/aic_ext_test.c lib/openaic.c lib/cjson/cJSON.c \
    -Ilib -Ilib/cjson -Isrc -I"$PATCH_DIR/include" \
    -L"$PATCH_DIR" -Wl,-rpath,"$PWD/$PATCH_DIR" \
    -lcrypto -lssl -Wall -Wextra -O2
./build/aic_ext_test test/vectors/out

"${CC:-cc}" -o build/aic_chain_test test/aic_chain_test.c lib/openaic.c lib/cjson/cJSON.c \
    -Ilib -Ilib/cjson -Isrc -I"$PATCH_DIR/include" \
    -L"$PATCH_DIR" -Wl,-rpath,"$PWD/$PATCH_DIR" \
    -lcrypto -lssl -Wall -Wextra -O2
./build/aic_chain_test test/vectors/out

"${CC:-cc}" -o build/aic_tls_test test/aic_tls_test.c \
    -Isrc -I"$PATCH_DIR/include" \
    -L"$PATCH_DIR" -Wl,-rpath,"$PWD/$PATCH_DIR" \
    -lssl -lcrypto -Wall -Wextra -O2
./build/aic_tls_test

echo "==> CLC core tests"
make test-clc

echo "==> SDK libs"
make sdk-libs

echo "==> SDK install smoke"
make test-sdk

echo "==> build OK"
