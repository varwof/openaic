#!/bin/sh
# ci/tls-interop-smoke.sh — live TLS 1.3 handshakes between patched OpenSSL
# (C) and Go/Java/.NET peers, with AIC verification on the C side.
set -eu

cd "$(dirname "$0")/.."
PATCH_DIR="${PATCH_DIR:-patch-dir}"
V=test/vectors/out

if [ "$(uname -s)" = "Darwin" ] && [ -d "$PATCH_DIR" ]; then
    DYLD_LIBRARY_PATH="$PWD/$PATCH_DIR${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
    export DYLD_LIBRARY_PATH
fi

# By default the C peer requires TLS 1.3. macOS .NET (SslStream/SecureTransport)
# supports TLS 1.2 only, so the .NET section relaxes the C peer to TLS 1.2.
C_ALLOW_TLS12="${TLS_INTEROP_ALLOW_TLS12:-0}"

if [ ! -f "$V/aic-good.pem" ]; then
    (cd test/vectors && go mod tidy && go run . -out out/)
fi

mkdir -p build
cc -o build/tls_interop test/tls_interop.c \
    -I"$PATCH_DIR/include" -L"$PATCH_DIR" -Wl,-rpath,"$PWD/$PATCH_DIR" \
    -lssl-aic -lcrypto-aic -Wall -Wextra -O2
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

# run_peer_server <name> <server-cmd...> -- C client connects to the server
run_c_client() {
    name="$1"; server_log="build/$name-server.log"; client_log="build/c-client-$name.log"
    shift
    rm -f "$server_log" "$client_log"
    "$@" > "$server_log" 2>&1 &
    pid=$!
    port="$(wait_port "$server_log")"
    TLS_INTEROP_ALLOW_TLS12="$C_ALLOW_TLS12" \
        ./build/tls_interop client "$port" "$V/aic-good.pem" "$V/user-principal.pem" \
        > "$client_log" 2>&1 || { cat "$server_log" "$client_log"; exit 1; }
    wait "$pid" || { cat "$server_log"; exit 1; }
    cat "$server_log" "$client_log"
    grep -q '^C_CLIENT_OK verify=0 ' "$client_log"
}

# run_c_server <name> <client-cmd...> -- C server accepts a foreign client
run_c_server() {
    name="$1"; server_log="build/$name-cserver.log"; client_log="build/$name-client.log"
    shift
    rm -f "$server_log" "$client_log"
    TLS_INTEROP_ALLOW_TLS12="$C_ALLOW_TLS12" \
        ./build/tls_interop server "$V/aic-good.pem" "$V/aic-good-key.pem" \
        "$V/aic-good.pem" "$V/user-principal.pem" > "$server_log" 2>&1 &
    pid=$!
    port="$(wait_port "$server_log")"
    "$@" "127.0.0.1:$port" > "$client_log" 2>&1 || { cat "$server_log" "$client_log"; exit 1; }
    wait "$pid" || { cat "$server_log"; exit 1; }
    cat "$server_log" "$client_log"
    grep -q '^C_SERVER_OK verify=0 ' "$server_log"
}

echo "==> C client -> Go server"
run_c_client go ./build/tls_interop_go -mode server \
    -cert "$V/aic-good.pem" -key "$V/aic-good-key.pem"
grep -q '^GO_SERVER_OK ' build/go-server.log

echo "==> Go client -> C server"
run_c_server go sh -c 'exec ./build/tls_interop_go -mode client -addr "$1" \
    -cert test/vectors/out/aic-good.pem -key test/vectors/out/aic-good-key.pem \
    -ca test/vectors/out/aic-good.pem' sh
grep -q '^GO_CLIENT_OK ' build/go-client.log

if command -v javac >/dev/null 2>&1 && command -v java >/dev/null 2>&1; then
    echo "==> compiling Java peer"
    mkdir -p build/java
    javac -d build/java test/tls_interop_java/TlsInterop.java

    echo "==> C client -> Java server"
    run_c_client java java -Djava.net.preferIPv4Stack=true -cp build/java \
        TlsInterop server "$V/aic-good.pem" "$V/aic-good-key.pem"
    grep -q '^JAVA_SERVER_OK ' build/java-server.log

    echo "==> Java client -> C server"
    run_c_server java sh -c 'port="${1##*:}"; exec java -Djava.net.preferIPv4Stack=true \
        -cp build/java TlsInterop client localhost "$port" \
        test/vectors/out/aic-good.pem test/vectors/out/aic-good-key.pem \
        test/vectors/out/aic-good.pem' sh
    grep -q '^JAVA_CLIENT_OK ' build/java-client.log
else
    if [ "${REQUIRE_TLS_INTEROP:-0}" = "1" ]; then
        echo "ERROR: javac/java not found (REQUIRE_TLS_INTEROP=1)" >&2
        exit 1
    fi
    echo ">> javac/java not found; skipping Java TLS interop"
fi

if command -v dotnet >/dev/null 2>&1; then
    echo "==> building .NET peer"
    dotnet build test/tls_interop_dotnet/TlsInterop.csproj -c Release \
        -o build/dotnet_interop --nologo > build/dotnet-build.log 2>&1 || {
        tail -40 build/dotnet-build.log; exit 1; }
    if [ "$(uname -s)" = "Darwin" ]; then
        echo ">> macOS .NET SslStream lacks TLS 1.3 server support; using TLS 1.2 for .NET interop"
        C_ALLOW_TLS12=1
        TLS_INTEROP_DOTNET_TLS12=1
        export TLS_INTEROP_DOTNET_TLS12
    fi

    echo "==> C client -> .NET server"
    run_c_client dotnet dotnet build/dotnet_interop/tls_interop_dotnet.dll \
        server "$V/aic-good.pem" "$V/aic-good-key.pem"
    grep -q '^DOTNET_SERVER_OK ' build/dotnet-server.log

    echo "==> .NET client -> C server"
    run_c_server dotnet sh -c 'port="${1##*:}"; exec dotnet \
        build/dotnet_interop/tls_interop_dotnet.dll client localhost "$port" \
        test/vectors/out/aic-good.pem test/vectors/out/aic-good-key.pem \
        test/vectors/out/aic-good.pem' sh
    grep -q '^DOTNET_CLIENT_OK ' build/dotnet-client.log
else
    if [ "${REQUIRE_TLS_INTEROP:-0}" = "1" ]; then
        echo "ERROR: dotnet not found (REQUIRE_TLS_INTEROP=1)" >&2
        exit 1
    fi
    echo ">> dotnet not found; skipping .NET TLS interop"
fi

echo ">> C/Go/Java/.NET TLS interop OK"
