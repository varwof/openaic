#!/usr/bin/env bash
# End-to-end bear verification assertions for openaic-tool verify-jwt.
# Requires: build/openaic-tool and test/verify_jwt/out filled by the Go mint.
set -u
cd "$(dirname "$0")/../.." || exit 1
if [ "$(uname -s)" = "Darwin" ] && [ -d patch-dir ]; then
    export DYLD_LIBRARY_PATH="$PWD/patch-dir${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
fi
T=build/openaic-tool
OUT=test/verify_jwt/out
fails=0

expect_ok() {
    # $1 = name, $2... = extra args for the verifier
    local name=$1; shift
    if "$T" verify-jwt "$OUT/$name.jwt" --key "$OUT/$name.pub.pem" --allow-unconstrained-bearer "$@" >/dev/null 2>&1; then
        echo "ok   $name"
    else
        echo "FAIL $name (expected verify OK)"
        fails=$((fails+1))
    fi
}

expect_fail() {
    # $1 = name, $2 = expected error substring, $3... = extra args
    local name=$1 want=$2; shift 2
    local got
    got=$("$T" verify-jwt "$OUT/$name.jwt" --key "$OUT/$name.pub.pem" --allow-unconstrained-bearer "$@" 2>&1)
    if [[ $got == *"$want"* ]]; then
        echo "ok   $name ($want)"
    else
        echo "FAIL $name (want '$want', got: $got)"
        fails=$((fails+1))
    fi
}

# valid tokens across every implemented algorithm
expect_ok good
expect_ok ed
expect_ok ed25519
expect_ok rsa
expect_ok mldsa44
expect_ok mldsa65
expect_ok mldsa87

# claim/expectation paths
expect_fail expired 'step3: token expired'
expect_fail badiss 'iss mismatch' --iss https://issuer.example
expect_ok   good     --aud service-a
expect_fail good     'aud mismatch' --aud other-svc

# time window: a token whose nbf is in the future must be rejected for the
# whole window, then accepted once --now moves inside [nbf, exp]
expect_fail notyet 'step3: token not yet valid (nbf)'
NOW=$(date +%s)
expect_ok   notyet --now $((NOW + 3600))

# negating with --now resurrects an expired token (in (iat, exp));
# derive the timestamp from the token itself so a slow test run stays stable.
EXPIRED_NOW=$(python3 - "$OUT/expired.jwt" <<'PY'
import base64, json, sys
tok = open(sys.argv[1]).read().strip().split('.')[1]
tok += '=' * (-len(tok) % 4)
print(json.loads(base64.urlsafe_b64decode(tok))['exp'] - 10)
PY
)
expect_ok expired --now "$EXPIRED_NOW"

# forging/tampering attempts
# (1) corrupt one base64url char of the signature segment
python3 - "$OUT/good.jwt" "$OUT/tamper.jwt" <<'PY'
import base64, sys
with open(sys.argv[1]) as f:
    h, p, s = f.read().strip().split(".")
s = list(s)
s[0] = "Q" if s[0] != "Q" else "R"
with open(sys.argv[2], "w") as f:
    f.write(".".join([h, p, "".join(s)]) + "\n")
PY
expect_fail tamper 'step1: outer signature invalid' --key "$OUT/good.pub.pem"
# (2) cross-key attempts
expect_fail ed 'Ed25519 key' --key "$OUT/rsa.pub.pem"
expect_fail rsa 'RSA JWS algorithm requires an RSA key' --key "$OUT/ed.pub.pem"
# EC key/signature must not be accepted under RSA/PSS algorithm names.
expect_fail ec-rs256 'RSA JWS algorithm requires an RSA key'
expect_fail ec-ps256 'RSA JWS algorithm requires an RSA key'
expect_fail ec-ps384 'RSA JWS algorithm requires an RSA key'
expect_fail ec-ps512 'RSA JWS algorithm requires an RSA key'
expect_fail mldsa65 'requires an ML-DSA-65 key' --key "$OUT/ed.pub.pem"

# AIC -03 defaults: unconstrained bearer needs explicit opt-in; RequirePQC
# rejects classical outer alg and accepts ML-DSA.
got=$("$T" verify-jwt "$OUT/good.jwt" --key "$OUT/good.pub.pem" 2>&1)
if [[ $got == *"cnf proof-of-possession required"* ]]; then
    echo "ok   bare token rejected without --allow-unconstrained-bearer"
else
    echo "FAIL bare token default (got: $got)"
    fails=$((fails+1))
fi
expect_ok mldsa65 --require-pqc
expect_fail good 'deployment policy requires ML-DSA' --require-pqc
expect_fail dupkey 'outer payload contains duplicate JSON member names'

# token size bound (hard limit 64 KiB)
python3 - "$OUT/oversize.jwt" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    f.write("A" * 70000)
PY
cp "$OUT/good.pub.pem" "$OUT/oversize.pub.pem"
expect_fail oversize 'step0: token size'

# AIC-JWT step7 constraints / step8 depth / step10 status
expect_ok   constraint-ok --concurrent 1
expect_fail constraint-ok 'step7: aic.constraints: max-concurrent: concurrent count 2 exceeds max 2' --concurrent 2
expect_ok   constraint-unknown
expect_fail constraint-unknown 'step7: aic.constraints: unknown constraint type "mystery" (strict mode)' --constraint-strict
expect_ok   constraint-cidr --source-ip 192.0.2.7
expect_fail constraint-cidr 'step7: aic.constraints: allowed-cidr: source IP 198.51.100.1 not in allowed ranges' --source-ip 198.51.100.1
expect_fail constraint-cidr 'step7: aic.constraints: allowed-cidr: no source IP in request context'
expect_ok   depth
expect_fail depth 'step8: max_depth 2 exceeds recommended limit 1' --reject-depth-gt1
expect_fail chain-depth 'step8: chain_depth 1 not supported'
expect_fail status 'step10: status claim present but no status checker configured'
expect_ok   status --status-ok
expect_fail status 'step10: token status check failed' --status-deny

# AIC-JWT step9 requested capability + scheme plugin
expect_ok   good --request-capability std/database-v1:documents:select:doc1 --plugin-allow
expect_fail good 'step9: capability std/database-v1:documents:insert:doc1 not allowed by aic.capabilities' --request-capability std/database-v1:documents:insert:doc1 --plugin-allow
expect_fail good 'step9: unknown capability scheme "std/database-v1" (fail-closed)' --request-capability std/database-v1:documents:select:doc1
expect_fail good 'step9: scheme plugin denies std/database-v1:documents:select:doc1: denied by test plugin' --request-capability std/database-v1:documents:select:doc1 --plugin-deny

# Persistent replay file: first use accepted, second use rejected.
REPLAY=$(mktemp /tmp/openaic-replay.XXXXXX)
rm -f "$REPLAY"
expect_ok good --replay-file "$REPLAY"
expect_fail good 'token replay detected' --replay-file "$REPLAY"
rm -f "$REPLAY"

echo "----"
if [[ $fails -eq 0 ]]; then
    echo "verify-jwt interop: ALL PASS"
else
    echo "verify-jwt interop: $fails FAILURE(S)"
    exit 1
fi