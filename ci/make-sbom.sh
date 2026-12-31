#!/bin/sh
# ci/make-sbom.sh <sbom.json> <build-info.txt>
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/.."
. "$SCRIPT_DIR/sha256-compat.sh"
SBOM="${1:?sbom path required}"
INFO="${2:?build info path required}"
VERSION="${OPENAIC_VERSION:-$(sed -n 's/^OPENAIC_VERSION[[:space:]]*?*=[[:space:]]*//p' config.mk)}"
OPENSSL_VERSION="$(sed -n 's/^OPENSSL_VERSION[[:space:]]*:=[[:space:]]*//p' config.mk)"
PATCH_FILE="${PATCH_FILE:-$(sed -n 's/^PATCH_FILE[[:space:]]*:=[[:space:]]*//p' config.mk)}"
TARBALL="${OPENSSL_TARBALL:-openssl-${OPENSSL_VERSION}.tar.gz}"
TAR_SHA="$(sha256_file "$TARBALL" 2>/dev/null || echo unknown)"
PATCH_SHA="$(sha256_file "$PATCH_FILE")"
CJSON_SHA="$(cat lib/cjson/cJSON.c lib/cjson/cJSON.h | sha256_stdin)"
GIT_REV="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    BUILD_EPOCH="$SOURCE_DATE_EPOCH"
elif git rev-parse --verify HEAD >/dev/null 2>&1; then
    BUILD_EPOCH="$(git log -1 --format=%ct)"
else
    BUILD_EPOCH="$(date +%s)"
fi
BUILD_DATE="$(BUILD_EPOCH="$BUILD_EPOCH" python3 -c \
    'import datetime, os; print(datetime.datetime.fromtimestamp(int(os.environ["BUILD_EPOCH"]), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))')"

cat > "$INFO" <<EOF
openaic_version: $VERSION
openssl_baseline: $OPENSSL_VERSION
openssl_tarball: $TARBALL
openssl_tarball_sha256: $TAR_SHA
aic_patch: $PATCH_FILE
aic_patch_sha256: $PATCH_SHA
cjson_vendored_sha256: $CJSON_SHA
git_revision: $GIT_REV
build_date_utc: $BUILD_DATE
compiler: ${CC:-cc}
EOF

cat > "$SBOM" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "timestamp": "$BUILD_DATE",
    "component": {
      "type": "library",
      "name": "openaic",
      "version": "$VERSION",
      "description": "AIC + CLC C SDK on patched OpenSSL 3.5.10"
    },
    "properties": [
      { "name": "openaic:git_revision", "value": "$GIT_REV" }
    ]
  },
  "components": [
    {
      "type": "library",
      "name": "openssl",
      "version": "$OPENSSL_VERSION",
      "purl": "pkg:generic/openssl@$OPENSSL_VERSION",
      "properties": [
        { "name": "openaic:source_sha256", "value": "$TAR_SHA" },
        { "name": "openaic:aic_patch_sha256", "value": "$PATCH_SHA" }
      ]
    },
    {
      "type": "library",
      "name": "cJSON",
      "version": "vendored",
      "properties": [
        { "name": "openaic:source_sha256", "value": "$CJSON_SHA" }
      ]
    }
  ]
}
EOF
echo ">> wrote $SBOM and $INFO"
