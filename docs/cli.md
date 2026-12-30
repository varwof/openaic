# openaic-tool reference

`openaic-tool` links against the patched OpenSSL 3.5 LTS, libopenaic, cJSON
and the public AIC-JWT helper modules. The public CLI provides parsing and
printing, AIC extension verification, AIC-JWT bearer verification, certificate
to JWK/JWKS conversion, and SPIFFE helpers.

## Build

```sh
make openaic-tool        # builds OpenSSL libs once, then the tool
# manual:
make build               # patched OpenSSL first
cc -o openaic-tool cmd/openaic-tool/main.c lib/openaic.c lib/cjson/cJSON.c \
    src/aick_jwt.c src/aick_jwk.c src/aick_spiffe.c src/aick_nonce_file.c src/aick_digest.c \
    -Ilib -Ilib/cjson -Isrc -Iclc -DAICK_HAVE_OPENSSL -Ipatch-dir/include \
    -Lpatch-dir -Wl,-rpath,$(PWD)/patch-dir -lcrypto-aic -lssl-aic -lm -O2
```

## General

```sh
openaic-tool <print|verify|verify-jwt|cert-jwk|spiffe> ...
```

With no arguments or an unknown command, prints usage and exits 2.

## print

```sh
openaic-tool print <agent.pem>
```

Parses and prints the AIC extension:

- No AIC: prints `certificate has no AIC extension`, exits 0;
- AIC present: prints each field; `capability`/`authorizationConstraint`
  parameters are pretty-printed when valid JSON (e.g. `params={"level":2}`),
  otherwise marked `params=<non-json N bytes>`;
- `AIC_validate` failure prints `WARNING: fails spec validation`.

Example:

```text
AIC extension (critical=0):
  version: 1
  agentId: agent-7
  principalUid: acme:alice:OAeuHp-nMa4Retf8rm04-okJoRuhxOWzLQV4a7G4qCQ
  capability: tt:smart-device params={"level":2}
  authorizationConstraint: constraint:max-concurrent params={"max":3}
  delegationAuthorization:
    reasonCode: maintenance
    requestedLifetime: 3600
    timestamp: 2026-08-29 20:05:27Z
    nonce (32 bytes)
    signatureValue (72 bytes)
```

## verify

```sh
openaic-tool verify <agent.pem> [options]
```

Performs semantic verification of the end-entity certificate's AIC
(`AIC_verify_cert`).

| Option | Effect |
|--------|--------|
| `--user <principal.pem>` | principal cert; repeatable. `--verify-da` needs at least one |
| `--check-spki` | require `principalUid.keyHash == SHA-256(SPKI)` (default on) |
| `--no-check-spki` | skip the keyHash cross-check; still uses `--user` cert for DA verify |
| `--verify-da` | verify the DA signature (default on) |
| `--no-verify-da` | skip DA signature verification |
| `--require` | fail if the cert lacks an AIC extension |
| `--no-require` | tolerate missing AIC (return success with a notice, default) |
| `--check-spiffe` | enforce AIC -03 SPIFFE agentId mapping when a SPIFFE SAN is present |
| `--require-pqc` | require ML-DSA/Composite on DA and certificate signatures/keys |
| `--replay` | anti-replay: reject reused nonces (stateful, in-process one-shot) |

Exit codes:

| Result | Prints | Exit code |
|--------|--------|-----------|
| verification passed | `AIC verified OK` | 0 |
| AIC present but failed | `AIC verification FAILED` | 1 |
| no AIC and not `--require` | `certificate has no AIC extension (not required)` | 0 |
| argument/usage error | usage message | 2 |

Typical usage:

```sh
# default: keyHash cross-check + DA signature
openaic-tool verify agent.pem --user user-principal.pem

# structural check only (no signature verification)
openaic-tool verify agent.pem --no-verify-da

# skip the keyHash cross-check (e.g. principal SPKI rotated) but still verify
openaic-tool verify agent.pem --user user-principal.pem --no-check-spki

# with anti-replay (second use of the same nonce is rejected)
openaic-tool verify agent.pem --user user-principal.pem --replay
```

## Mapping to `AIC_verify_cert` return values

| Exit code | `AIC_verify_cert` return |
|-----------|--------------------------|
| 0 | 1 (pass) or -1 (no AIC, not required) |
| 1 | 0 (AIC present but failed) |
| 2 | — (usage error, not invoked) |

Verification semantics (flow, signature-algorithm dispatch, security
boundaries) are in [verify.md](verify.md).

## verify-jwt

```sh
openaic-tool verify-jwt <token> (--key <pubkey.pem> | --cert <cert.pem>)
     [--iss <value>] [--aud <value>] [--now <unix>]
     [--allow-unconstrained-bearer] [--require-pqc]
     [--principal-key <pubkey.pem>] [--presenter-key <pubkey.pem>]
     [--require-jti-nonce-match] [--constraint-strict] [--reject-depth-gt1]
     [--source-ip <ip>] [--concurrent <n>] [--status-ok|--status-deny]
     [--pa <pa.json>] [--request-capability <scheme:id>]
     [--request-params <json>] [--plugin-allow|--plugin-deny] [--decision]
```

Bearer AIC-JWT verification: parses the JWS compact serialization, enforces
the AIC-JWT alg allowlist (ES256/384/512, RS256/384/512, PS256/384/512,
EdDSA, Ed25519, ML-DSA-44/65/87), verifies the signature under the supplied
public key, checks the outer-claim shape (iss/sub/aud/iat/exp/jti/cnf,
aic.ver=1, principal, 1..256 capabilities, ≤32 constraints) and validates
`exp`/`nbf`/`iat` against `now` with no leeway.  Mirrors the Go reference
(`aicjwt`).

By default a token requires a presenter proof-of-possession; the CLI exposes
`--allow-unconstrained-bearer` to explicitly opt into bare verification mode
(mirroring Go `AllowUnconstrainedBearer`).  `--require-pqc` rejects classical
outer/DA JWS algorithms and accepts only ML-DSA-44/65/87.  When the outer
token carries `da`, `--principal-key` verifies the inner DA JWT (required);
`--presenter-key` is required for DA `ver=3` `agent_key_binding`.

Additional validation steps mirror `aicjwt.Validate`: `--require-jti-nonce-match`
requires outer `jti == DA nonce`; `--constraint-strict` rejects unknown
`aic.constraints`; `--reject-depth-gt1` rejects `max_depth > 1`; `--source-ip`
and `--concurrent` provide request context for `allowed-cidr` /
`max-concurrent`; `--status-ok` / `--status-deny` simulate the step10 token
status checker. `--pa` supplies the PrincipalAuthorization material required
for representative-mode step6; `--request-capability` plus
`--plugin-allow`/`--plugin-deny` exercise step9 capability matching and the
scheme plugin (no plugin => unknown scheme fails closed). `--decision` prints
the derived decision (`actor`, `executor`, `principal`, capabilities, notes).
`--issuer-jwks` / `--principal-jwks` resolve the outer issuer key or inner DA
principal key by JOSE `kid` (EC/RSA/Ed25519/ML-DSA JWK); `--key` may be omitted
when `--issuer-jwks` is supplied. `--replay-file` uses a
persistent newline-separated nonce/jti store (first use appended, reuse
rejected as replay). `--plugin-registry-allow` / `--plugin-registry-deny`
register scheme-keyed step9 plugins in the `aicjwt` plugin registry model
(repeatable); unregistered schemes fail closed.

`<token>` is a file path or `-` for stdin.  `--key` reads a PEM public key;
`--cert` extracts the public key from a certificate.  `--now` overrides the
clock (for tests); `--iss`/`--aud` pin the issuer/audience.

On success prints the outer header and payload JSON plus a summary of the
AIC capabilities/constraints and exits 0; on failure prints the reason
(`step1:`/`step2:`/`step3:` prefixed, like the reference) and exits 1.

Exit codes: 0 verified, 1 verification failed, 2 usage.

Example:

```sh
openaic-tool verify-jwt agent.jwt --key verifier.pub.pem --iss https://issuer.example
```

## spiffe

```sh
openaic-tool spiffe parse <id>
openaic-tool spiffe verify <cert.pem> <expected-id>
```

Parses/validates a SPIFFE ID (lowercased trust domain, RFC 7555 charset/dot
rules) or verifies a certificate SAN URI against an expected ID
(case-insensitive trust domain, verbatim path).

## cert-jwk

```sh
openaic-tool cert-jwk <cert.pem> [--jwks]
```

Converts an X.509 certificate into a public JWK (`kty`/`crv`/`x`/`y`,
`n`/`e`, `pub`, plus `kid`, `use`, `x5c`, `x5t`) or a one-key JWKS document,
matching `aicjwt.CertToJWK` / `BuildJWKSJSON`.
