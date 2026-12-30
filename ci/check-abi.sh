#!/bin/sh
# ci/check-abi.sh — compare exported symbols/SONAMEs (Linux) or
# install names (macOS) with the frozen ABI lists.
set -eu

cd "$(dirname "$0")/.."
PATCH_DIR="${PATCH_DIR:-patch-dir}"
SDK_DIR="${SDK_DIR:-build/sdk}"
IS_DARWIN=0
if [ "$(uname -s)" = "Darwin" ]; then
    IS_DARWIN=1
fi

symbols() {
    lib="$1"
    if [ "$IS_DARWIN" = 1 ]; then
        # Mach-O C symbols carry one leading underscore.
        nm -gU "$lib" | awk 'NF >= 3 {print $NF}' | sed 's/^_//' |
            grep -Ev '^_(mh|dyld)_' || true
    else
        nm -D --defined-only "$lib" | awk '{print $3}' | sed 's/@@.*//'
    fi
}

check_list() {
    lib="$1"
    pattern="$2"
    want_file="$3"
    if [ ! -f "$want_file" ]; then
        echo "ERROR: missing ABI list $want_file" >&2
        exit 1
    fi
    got="$(mktemp)"
    symbols "$lib" | grep -E "$pattern" | LC_ALL=C sort -u > "$got"
    LC_ALL=C sort -u "$want_file" > "$got.want"
    if ! diff -u "$got.want" "$got" >/tmp/openaic-abi-diff.txt; then
        echo "ERROR: exported ABI differs for $lib (update $want_file if intentional)" >&2
        cat /tmp/openaic-abi-diff.txt >&2
        rm -f "$got" "$got.want"
        exit 1
    fi
    rm -f "$got" "$got.want"
}

if [ "$IS_DARWIN" = 1 ]; then
    check_list "$PATCH_DIR/libcrypto-aic.3.dylib" '^AIC_' abi/libcrypto-aic-symbols.txt
    check_list "$PATCH_DIR/libssl-aic.3.dylib" 'aic' abi/libssl-aic-symbols.txt
    check_list "$SDK_DIR/libopenaic.0.dylib" '.' abi/libopenaic-symbols.txt
    check_list "$SDK_DIR/libopenaic-clc.0.dylib" '.' abi/libopenaic-clc-symbols.txt
    check_list "$SDK_DIR/libopenaic-cjson.0.dylib" '.' abi/libopenaic-cjson-symbols.txt
else
    check_list "$PATCH_DIR/libcrypto-aic.so.3" '^AIC_' abi/libcrypto-aic-symbols.txt 1
    check_list "$PATCH_DIR/libssl-aic.so.3" 'aic' abi/libssl-aic-symbols.txt 1
    check_list "$SDK_DIR/libopenaic.so.0" '.' abi/libopenaic-symbols.txt
    check_list "$SDK_DIR/libopenaic-clc.so.0" '.' abi/libopenaic-clc-symbols.txt
    check_list "$SDK_DIR/libopenaic-cjson.so.0" '.' abi/libopenaic-cjson-symbols.txt

    # Linux symbol versioning: every AIC/libssl symbol must carry OPENSSL_3.5.0.
    for item in "libcrypto-aic.so.3:^AIC_" "libssl-aic.so.3:aic"; do
        lib="${item%%:*}"
        pattern="${item#*:}"
        bad="$(nm -D --defined-only --with-symbol-versions "$PATCH_DIR/$lib" |
            awk '{print $3}' | grep -E "$pattern" |
            grep -v '@@OPENSSL_3.5.0$' || true)"
        if [ -n "$bad" ]; then
            echo "ERROR: symbols without OPENSSL_3.5.0 version in $lib:" >&2
            echo "$bad" >&2
            exit 1
        fi
    done
fi

if [ "$IS_DARWIN" = 1 ]; then
    for pair in \
        "libopenaic.0.dylib:@rpath/libopenaic.0.dylib" \
        "libopenaic-clc.0.dylib:@rpath/libopenaic-clc.0.dylib" \
        "libopenaic-cjson.0.dylib:@rpath/libopenaic-cjson.0.dylib"; do
        lib="${pair%%:*}"
        want="${pair#*:}"
        got="$(otool -D "$SDK_DIR/$lib" 2>/dev/null | sed -n '2p')"
        if [ "$got" != "$want" ]; then
            echo "ERROR: $SDK_DIR/$lib install_name is '$got', want '$want'" >&2
            exit 1
        fi
    done
    for pair in \
        "libcrypto-aic.3.dylib:@rpath/libcrypto-aic.3.dylib" \
        "libssl-aic.3.dylib:@rpath/libssl-aic.3.dylib"; do
        lib="${pair%%:*}"
        want="${pair#*:}"
        got="$(otool -D "$PATCH_DIR/$lib" 2>/dev/null | sed -n '2p')"
        if [ "$got" != "$want" ]; then
            echo "ERROR: $PATCH_DIR/$lib install_name is '$got', want '$want'" >&2
            exit 1
        fi
    done
else
    for pair in "libopenaic.so.0:libopenaic.so.0" "libopenaic-clc.so.0:libopenaic-clc.so.0" "libopenaic-cjson.so.0:libopenaic-cjson.so.0"; do
        lib="${pair%%:*}"
        soname="${pair##*:}"
        if ! readelf -d "$SDK_DIR/$lib" 2>/dev/null | grep -q "SONAME.*\[$soname\]"; then
            echo "ERROR: $SDK_DIR/$lib missing SONAME $soname" >&2
            exit 1
        fi
    done
fi

echo ">> ABI symbol/install-name check OK"
