#!/bin/sh
# ci/build.sh — build OpenSSL 3.5.10 + AIC patch and run the test suite.
set -eu

cd "$(dirname "$0")/.."

make check-patch
make test-all
make test-openssl
make check-abi
make test-sdk
make check-dist

echo "==> CI build OK"
