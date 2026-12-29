#!/bin/sh
# ci/check-patch.sh — verify the distributable patch is based on the
# configured OpenSSL release tarball and matches the surgery tree.
set -eu

cd "$(dirname "$0")/.."
TOP="$PWD"
OPENSSL_VERSION="$(sed -n 's/^OPENSSL_VERSION[[:space:]]*:=[[:space:]]*//p' config.mk)"
PATCH_FILE="${PATCH_FILE:-$(sed -n 's/^PATCH_FILE[[:space:]]*:=[[:space:]]*//p' config.mk)}"
OPENSSL_TARBALL="${OPENSSL_TARBALL:-openssl-${OPENSSL_VERSION}.tar.gz}"
OPENSSL_URL_BASE="${OPENSSL_URL_BASE:-https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}}"

if [ ! -f "$OPENSSL_TARBALL" ]; then
    echo "==> fetching $OPENSSL_TARBALL"
    curl -fL -o "$OPENSSL_TARBALL" "$OPENSSL_URL_BASE/$OPENSSL_TARBALL"
fi

CHECK_DIR="$TOP/build/patch-check"
rm -rf "$CHECK_DIR"
mkdir -p "$CHECK_DIR"
tar -xzf "$OPENSSL_TARBALL" -C "$CHECK_DIR" --strip-components=1

ver_major="$(sed -n 's/^MAJOR=//p' "$CHECK_DIR/VERSION.dat")"
ver_minor="$(sed -n 's/^MINOR=//p' "$CHECK_DIR/VERSION.dat")"
ver_patch="$(sed -n 's/^PATCH=//p' "$CHECK_DIR/VERSION.dat")"
if [ "$ver_major.$ver_minor.$ver_patch" != "$OPENSSL_VERSION" ]; then
    echo "ERROR: tarball is OpenSSL $ver_major.$ver_minor.$ver_patch, config expects $OPENSSL_VERSION" >&2
    exit 1
fi

echo "==> checking patch applies to pristine $OPENSSL_VERSION"
(cd "$CHECK_DIR" && patch -p1 --dry-run < "$TOP/$PATCH_FILE" >/dev/null)
(cd "$CHECK_DIR" && patch -p1 < "$TOP/$PATCH_FILE" >/dev/null)

# The release metadata must not be altered by the patch.
if [ "$(sed -n 's/^PATCH=//p' "$CHECK_DIR/VERSION.dat")" != "$ver_patch" ]; then
    echo "ERROR: patch changed VERSION.dat" >&2
    exit 1
fi

if [ -d "$TOP/openssl-src/.git" ]; then
    if [ -n "$(git -C "$TOP/openssl-src" status --porcelain)" ]; then
        echo "ERROR: openssl-src has uncommitted changes" >&2
        exit 1
    fi
    if ! git -C "$TOP/openssl-src" rev-parse --verify openssl-3.5.10-base >/dev/null 2>&1; then
        echo "ERROR: openssl-src has no openssl-3.5.10-base tag" >&2
        exit 1
    fi
    basever="$(git -C "$TOP/openssl-src" show openssl-3.5.10-base:VERSION.dat |
        awk -F= '/^(MAJOR|MINOR|PATCH)=/{printf "%s%s", (n++ ? "." : ""), $2}')"
    if [ "$basever" != "$OPENSSL_VERSION" ]; then
        echo "ERROR: openssl-src baseline is $basever, expected $OPENSSL_VERSION" >&2
        exit 1
    fi
    git -C "$TOP/openssl-src" diff --binary openssl-3.5.10-base..HEAD > "$CHECK_DIR/regenerated.patch"
    if ! cmp -s "$TOP/$PATCH_FILE" "$CHECK_DIR/regenerated.patch"; then
        echo "ERROR: $PATCH_FILE is out of date with openssl-src (run make gen-patch)" >&2
        exit 1
    fi
    echo "==> surgery tree matches $PATCH_FILE (baseline $basever)"
fi

echo ">> patch baseline check OK ($OPENSSL_VERSION)"
