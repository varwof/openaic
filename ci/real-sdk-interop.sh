#!/bin/sh
# ci/real-sdk-interop.sh — validate openaic/Go-generated AIC vectors and
# cross-language corpora using the real varwof/aic-lib-java and
# varwof/aic-lib-dotnet SDKs (sibling checkouts at ../aic-lib-java and
# ../aic-lib-dotnet, or override with AIC_LIB_JAVA_DIR / AIC_LIB_DOTNET_DIR).
set -eu
cd "$(dirname "$0")/.."
ROOT="$PWD"
JAVA_SDK="${AIC_LIB_JAVA_DIR:-$ROOT/../aic-lib-java}"
DOTNET_SDK="${AIC_LIB_DOTNET_DIR:-$ROOT/../aic-lib-dotnet}"
V="$ROOT/test/vectors/out"
C="$ROOT/test/cross_language"

if [ ! -d "$JAVA_SDK/src/main/java" ]; then
    echo "ERROR: missing aic-lib-java at $JAVA_SDK" >&2
    exit 1
fi
if [ ! -f "$DOTNET_SDK/src/Varwof.Aic/Varwof.Aic.csproj" ]; then
    echo "ERROR: missing aic-lib-dotnet at $DOTNET_SDK" >&2
    exit 1
fi
if [ ! -f "$V/aic-good.pem" ]; then
    (cd test/vectors && go mod tidy && go run . -out out/)
fi

# Build Java SDK main sources from the sibling checkout. Its lib/ jars are
# gitignored, so fetch them from Maven Central into the checkout when absent.
if ! ls "$JAVA_SDK"/lib/bcprov-jdk18on-*.jar >/dev/null 2>&1; then
    (cd "$JAVA_SDK" && bash scripts/fetch-deps.sh)
fi
rm -rf "$JAVA_SDK/target/classes" "$ROOT/build/sdk-interop-java"
mkdir -p "$JAVA_SDK/target/classes" "$ROOT/build/sdk-interop-java"
(
    cd "$JAVA_SDK"
    find src/main/java -name '*.java' > target/main-sources.txt
    JAVA_LIBS="$(find lib -name '*.jar' \
        ! -name '*console-standalone*' ! -name '*junit*' \
        ! -name '*opentest4j*' ! -name '*platform-*' | tr '\n' ':')"
    javac --release 17 -encoding UTF-8 -cp "$JAVA_LIBS" \
        -d target/classes @target/main-sources.txt
)
JAVA_CP="$JAVA_SDK/target/classes:$(find "$JAVA_SDK/lib" -name '*.jar' \
    ! -name '*console-standalone*' ! -name '*junit*' \
    ! -name '*opentest4j*' ! -name '*platform-*' | tr '\n' ':')"
javac --release 17 -encoding UTF-8 -cp "$JAVA_CP" \
    -d "$ROOT/build/sdk-interop-java" \
    "$ROOT/test/sdk_interop_java/AicSdkInterop.java"
java -cp "$ROOT/build/sdk-interop-java:$JAVA_CP" AicSdkInterop "$V" "$C"

# Build and run the .NET harness against the sibling Varwof.Aic project.
DOTNET_LOG="$ROOT/build/sdk-interop-dotnet.log"
if ! dotnet run --project "$ROOT/test/sdk_interop_dotnet/Varwof.Openaic.Interop.csproj" \
        -c Release -- "$V" "$C" > "$DOTNET_LOG" 2>&1; then
    tail -80 "$DOTNET_LOG"
    exit 1
fi
tail -5 "$DOTNET_LOG"

echo ">> real Java/.NET SDK interop OK"
