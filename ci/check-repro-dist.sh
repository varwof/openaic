#!/bin/sh
# ci/check-repro-dist.sh — verify the SDK dist archive is byte-reproducible.
set -eu
cd "$(dirname "$0")/.."
VERSION="${OPENAIC_VERSION:-$(sed -n 's/^OPENAIC_VERSION[[:space:]]*?*=[[:space:]]*//p' config.mk)}"
DIST_TAG="${DIST_TAG:-}"
TAR="build/dist/openaic-${VERSION}${DIST_TAG}.tar.gz"
FIRST="build/dist/openaic-repro-first.tar.gz"

[ -f "$TAR" ] || { echo "ERROR: missing $TAR (run make dist-sdk)" >&2; exit 1; }
cp -f "$TAR" "$FIRST"
make dist-sdk >/dev/null
if cmp -s "$FIRST" "$TAR"; then
    rm -f "$FIRST"
    echo ">> reproducible SDK dist archive OK"
else
    echo "ERROR: repeated dist archive differs from first build" >&2
    ls -l "$FIRST" "$TAR"
    rm -f "$FIRST"
    exit 1
fi
