#!/bin/sh
# ci/check-abi.sh — compare exported symbols/SONAMEs with the frozen ABI lists.
set -eu

cd "$(dirname "$0")/.."
PATCH_DIR="${PATCH_DIR:-patch-dir}"
SDK_DIR="${SDK_DIR:-build/sdk}"

check_list() {
    lib="$1"
    pattern="$2"
    want_file="$3"
    check_version="$4"
    if [ ! -f "$want_file" ]; then
        echo "ERROR: missing ABI list $want_file" >&2
        exit 1
    fi
    got="$(mktemp)"
    nm -D --defined-only "$lib" | awk '{print $3}' | sed 's/@@.*//' |
        grep -E "$pattern" | LC_ALL=C sort -u > "$got"
    LC_ALL=C sort -u "$want_file" > "$got.want"
    if ! diff -u "$got.want" "$got" >/tmp/openaic-abi-diff.txt; then
        echo "ERROR: exported ABI differs for $lib (update $want_file if intentional)" >&2
        cat /tmp/openaic-abi-diff.txt >&2
        rm -f "$got" "$got.want"
        exit 1
    fi
    rm -f "$got" "$got.want"
    if [ "$check_version" = "1" ]; then
        bad="$(nm -D --defined-only --with-symbol-versions "$lib" |
            awk '{print $3}' | grep -E "$pattern" |
            grep -v '@@OPENSSL_3.5.0$' || true)"
        if [ -n "$bad" ]; then
            echo "ERROR: symbols without OPENSSL_3.5.0 version in $lib:" >&2
            echo "$bad" >&2
            exit 1
        fi
    fi
}

check_list "$PATCH_DIR/libcrypto-aic.so.3" '^AIC_' abi/libcrypto-aic-symbols.txt 1
check_list "$PATCH_DIR/libssl-aic.so.3" 'aic' abi/libssl-aic-symbols.txt 1
check_list "$SDK_DIR/libopenaic.so.0" '.' abi/libopenaic-symbols.txt 0
check_list "$SDK_DIR/libopenaic-clc.so.0" '.' abi/libopenaic-clc-symbols.txt 0
check_list "$SDK_DIR/libopenaic-cjson.so.0" '.' abi/libopenaic-cjson-symbols.txt 0

for pair in "libopenaic.so.0:libopenaic.so.0" "libopenaic-clc.so.0:libopenaic-clc.so.0" "libopenaic-cjson.so.0:libopenaic-cjson.so.0"; do
    lib="${pair%%:*}"
    soname="${pair##*:}"
    if ! readelf -d "$SDK_DIR/$lib" 2>/dev/null | grep -q "SONAME.*\[$soname\]"; then
        echo "ERROR: $SDK_DIR/$lib missing SONAME $soname" >&2
        exit 1
    fi
done

echo ">> ABI symbol/SONAME check OK"
