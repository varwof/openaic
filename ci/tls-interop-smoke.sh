#!/bin/sh
# ci/tls-interop-smoke.sh — live TLS 1.3 handshakes between patched OpenSSL
# (C) and Go, with AIC verification on the C side.
set -eu

cd "$(dirname "$0")/.."
PATCH_DIR="${PATCH_DIR:-patch-dir}"
V=test/vectors/out

if [ ! -f "$V/aic-good.pem" ]; then
    (cd test/vectors && go mod tidy && go run . -out out/)
fi

mkdir -p build
cc -o build/tls_interop test/tls_interop.c \
    -I"$PATCH_DIR/include" -L"$PATCH_DIR" -Wl,-rpath,"$PWD/$PATCH_DIR" \
    -lssl -lcrypto -Wall -Wextra -O2
(cd test/tls_interop && go build -o "$OLDPWD/build/tls_interop_go" .)

wait_port() {
    log="$1"
    i=0
    while [ "$i" -lt 100 ]; do
        if grep -q '^PORT ' "$log" 2>/dev/null; then
            awk '/^PORT /{print $2; exit}' "$log"
            return 0
        fi
        sleep 0.1
        i=$((i + 1))
    done
    echo "ERROR: no PORT line in $log" >&2
    cat "$log" >&2 || true
    return 1
}

echo "==> C client -> Go server"
rm -f build/go-server.log build/c-client.log
./build/tls_interop_go -mode server -cert "$V/aic-good.pem" \
    -key "$V/aic-good-key.pem" > build/go-server.log 2>&1 &
pid=$!
port="$(wait_port build/go-server.log)"
./build/tls_interop client "$port" "$V/aic-good.pem" "$V/user-principal.pem" \
    > build/c-client.log 2>&1 || { cat build/go-server.log build/c-client.log; exit 1; }
wait "$pid"
cat build/go-server.log build/c-client.log
grep -q '^C_CLIENT_OK verify=0 ' build/c-client.log
grep -q '^GO_SERVER_OK ' build/go-server.log

echo "==> Go client -> C server"
rm -f build/c-server.log build/go-client.log
./build/tls_interop server "$V/aic-good.pem" "$V/aic-good-key.pem" \
    "$V/aic-good.pem" "$V/user-principal.pem" > build/c-server.log 2>&1 &
pid=$!
port="$(wait_port build/c-server.log)"
./build/tls_interop_go -mode client -addr "127.0.0.1:$port" \
    -cert "$V/aic-good.pem" -key "$V/aic-good-key.pem" -ca "$V/aic-good.pem" \
    > build/go-client.log 2>&1 || { cat build/c-server.log build/go-client.log; exit 1; }
wait "$pid"
cat build/c-server.log build/go-client.log
grep -q '^C_SERVER_OK verify=0 ' build/c-server.log
grep -q '^GO_CLIENT_OK ' build/go-client.log

echo ">> C/Go TLS interop OK"
