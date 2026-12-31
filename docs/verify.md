# AIC verification semantics (verification hooks)

## Layered design

openaic deliberately separates "extension representation" from "JSON
semantics" so that the libcrypto-aic patch stays small and free of runtime
dependencies:

| Layer | Location | Responsibility | Dependencies |
|-------|----------|----------------|--------------|
| Extension method | libcrypto patch (`src/v3_aic.c`) | ASN.1 templates, d2i/i2d, printing, config v2i/i2v; `parameters` opaque bytes | none |
| Verification hooks | libcrypto patch (`src/aic_verify.c`) | DA verification, SPKI keyHash cross-check, nonce anti-replay (off by default) | none |
| Helper layer | `lib/openaic.c` | JSON parse/validate/pretty-print of `parameters`; base64url; `max-concurrent` constraint | cJSON (vendored) |
| CLI | `cmd/openaic-tool` | integrates both layers | patched OpenSSL + libopenaic + cJSON |

## Verification flow (`AIC_verify_cert`)

1. Read the AIC extension from the end-entity certificate
   (`X509_get_ext_d2i(cert, NID_aic, ...)`).
   - No AIC: with `AIC_VERIFY_REQUIRE` unset → return -1 (skip, treated as
     pass); set → return 0.
2. `AIC_validate()`: field-level constraints (lengths / 32-byte nonce /
   lifetime range / capability count / DA required / constraint schemeId
   allow-list). Failure → 0.
3. `AIC_VERIFY_REPLAY` (optional, off by default): anti-replay check on
   `da.nonce`, requires an external `AIC_REPLAY_CTX`. Replay → 0.
4. `AIC_VERIFY_CHECK_SPKI` (on by default): look up the **principal** (user)
   certificate among `untrusted` (and the verify chain/untrusted) where
   `principalUid.keyHash == SHA-256(SPKI)`. Not found → 0.
5. `AIC_VERIFY_VERIFY_DA` (on by default): rebuild `DelegationAuthTBS`
   (field order/tags strictly matching `types`), verify the DA signature with
   the principal certificate's public key according to the
   `signatureAlgorithm` OID. Failure → 0.

### DA version negotiation (types v0.6.0)

`AIC.verify_da_ex()` negotiates the `DelegationAuthTBS` version from the AIC's
`version` field, mirroring `core.VerifyDelegationAuthorization`:

- **version 0 / unspecified** — try v2 first (agent SPKI taken from the
  end-entity certificate), then fall back to v1 so pre-v0.6.0 certificates
  still verify transparently.
- **version 1** — v1 only (legacy DER, no `AgentKeyBinding`).
- **version 2** — v2 only: the TBS gains a trailing
  `[1] EXPLICIT AgentKeyBinding` with `keyHash = SHA-256(agent SPKI)`; fails
  closed if the agent SPKI is unavailable or the agent key does not match the
  one the DA was issued for (key-swap protection).
- **any other version** — rejected.

## Signature algorithm dispatch

| OID | Verification |
|-----|--------------|
| rsaEncryption + SHA-256/384/512 | `EVP_DigestVerify`, RSA-PKCS1 |
| rsassaPss + SHA-256 | `EVP_PKEY_CTX` with `RSA_PKCS1_PSS_PADDING`, saltlen = digest |
| ecdsa-with-SHA256/384/512 | `EVP_DigestVerify`, ECDSA (ASN.1 signature) |
| Ed25519 | `EVP_DigestVerify`, no digest (digest NULL) |
| id-ml-dsa-44/65/87 | `EVP_DigestVerify`, one-shot, no digest; key parameter set must match OID and `AlgorithmIdentifier.parameters` must be absent |
| Composite ML-DSA (RFC 10073) | ML-DSA component (label as ML-DSA context) + traditional component (RSA-PSS/PKCS1, ECDSA, Ed25519 or Ed448), strict AND; SPKI and signature OIDs must match; parameters absent |
| others | rejected |

ML-DSA and Composite ML-DSA use OpenSSL 3.5's native ML-DSA provider; no
cryptographic primitive is implemented by openaic. Composite ML-DSA principal
keys are carried in X.509 SPKI, which OpenSSL 3.5 cannot decode to `EVP_PKEY`;
`AIC_verify_cert()` therefore passes the principal's raw SPKI to
`AIC_verify_da_spki()`. The lower-level `AIC_verify_da_ex()` accepts an
`EVP_PKEY` and supports classical, Ed25519 and pure ML-DSA keys.

Certificate-chain verification is also extended: `x509_vfy.c` routes the
issuer signature check through `AIC_verify_x509_cert_signature()`, and
`v3_purp.c` matches a Composite ML-DSA issuer SPKI with the subject's signature
algorithm. This allows stock `X509_verify_cert()` / `openssl verify` to verify
certificates signed by a Composite ML-DSA CA; the issuer SPKI is parsed from
the certificate because OpenSSL cannot turn it into an `EVP_PKEY`.

The keyHash cross-check dispatches on `principalUid.hashAlgo` (absent defaults
to SHA-256) and supports SHA-256/384/512 and SHA3-256/384/512 with exact
output-length checks; unsupported algorithms fail closed. For PQC certificates
the hash is computed over the exact DER SubjectPublicKeyInfo carried by the
certificate, including ML-DSA and Composite ML-DSA keys.

Additional AIC -03 policy flags (all off by default):

- `AIC_VERIFY_CHECK_SPIFFE` — when the end-entity certificate carries a SPIFFE
  SAN URI, require `AIC.agentId` to be the final path segment (legacy exact
  full-URI match is accepted).
- `AIC_VERIFY_REQUIRE_PQC` — require the DA signature, the agent certificate's
  outer signature and subject key, and the supplied principal certificate's
  outer signature and subject key to all use ML-DSA or Composite ML-DSA.
- `AIC_validate()` also enforces the AIC -03 single-level profile:
  `DelegationDepthControl` (`chainDepth == 0`, 0..255, `chainDepth <= maxDepth`),
  unknown critical extension rejection, exact `principalUid.keyHash` length,
  requestedLifetime bounds and capability/constraint length limits.

## Verification policy

- AIC certificates default to `critical=false` in current spec/signing flows.
- Verification is integrated into `X509_verify_cert()` / TLS certificate chain
  verification:
  - **critical AIC** is verified automatically (fail closed if verification fails)
  - **non-critical AIC** is verified when AIC verification flags are configured
  - certificates with no AIC remain accepted unless `AIC_VERIFY_REQUIRE` is set
- `X509_V_FLAG_IGNORE_CRITICAL` does not bypass AIC verification failures.
- `aic_verify_cb()` remains as a deprecated compatibility no-op.

Stock OpenSSL verification behaviour for certificates without AIC is unchanged
unless AIC verification is explicitly required.

To enable for non-critical AIC (or to add policy flags):

```c
#include <openssl/x509_vfy.h>
#include <openssl/aic.h>

/* Method A: X.509 / TLS chain verification (recommended) */
X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx),
                                AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE);
/* TLS: SSL_CTX_set_aic_verify(ctx_ssl, AIC_VERIFY_DEFAULT); */

/* Method B: direct call (independent of X509_STORE_CTX) */
AIC_VERIFY_OPTS opts = { .flags = AIC_VERIFY_DEFAULT };
/* .check_time = 0 uses current time; set Unix seconds for deterministic
 * verification (also used for principal validity windows). */
int rc = AIC_verify_cert(agent_cert, untrusted, &opts);
```

## Principal lookup

`AIC_verify_cert()` searches the `untrusted` stack for a principal certificate
matching `principalUid.keyHash`. In chain/TLS verification, the store may also
provide `X509_STORE_set_aic_principal_cb()` to resolve principals by key hash.
Callbacks must return trusted principal certificates. The AIC layer enforces
the principal certificate's `notBefore`/`notAfter` validity window; chain
building and CRL/OCSP revocation of the principal certificate remain the
callback/trust-store responsibility.

Leaf certificate revocation is handled by OpenSSL's normal chain checks with
`X509_V_FLAG_CRL_CHECK` (and CRLs in the store), including AIC leaves.
A reference principal lookup helper is provided in
`<openaic/aick_principal.h>`: it matches `keyHash`, verifies the principal
chain/validity with `X509_STORE`, supports CRLs via `X509_V_FLAG_CRL_CHECK`
and an optional single OCSP response (`OCSP_basic_verify` + status/validity).

## Nonce anti-replay

`AIC_replay_set_ttl(ctx, seconds)` enables expiry-based cleanup (0 disables).
`AIC_replay_set_store(ctx, cb, arg)` routes nonce checks to an external
replay store (e.g. Redis/SQL/shared cache) for multi-process or restart-safe
deduplication. The callback receives the 32-byte nonce and configured TTL and
must return 1 if the nonce is fresh and recorded, or 0 for a replay/store
error; failures fail closed. Call `AIC_replay_set_store(ctx, NULL, NULL)` to
restore the in-process store. A POSIX file-backed reference store is provided
as `aick_replay_file_new()` / `aick_replay_file_check()` in
`<openaic/aick_replay_file.h>` (single-host/shared-filesystem; use Redis/SQL
for distributed deployments).


The spec requires a 32-byte random nonce to prevent DA replay. Threat model:

- Freshness is primarily guaranteed by the CA issuing a nonce challenge before
  signing (the `core` serve layer);
- This hook's `AIC_REPLAY_CTX` provides a session-scoped one-shot check
  (off by default, to avoid false positives in stateless verification);
- The in-process cache is an open-addressed hash table keyed with per-context
  random hash keys, bounded to 65536 live nonces (fail-closed at the bound),
  and supports expiry via `AIC_replay_set_ttl()`; cross-process/restart dedup
  is provided by `aick_replay_file_*` (shared filesystem) and
  `aick_replay_redis_*` (Redis `SET NX PX`, see `docs/policy.md`).
- Remaining production hardening (TODO): alert on clock deviation between
  `da.timestamp` and the local clock.

## Security boundaries and non-goals

- AIC is "authorization evidence", not a trust anchor. Critical AIC is
  verified automatically during `X509_verify_cert()` / TLS; non-critical AIC
  is opt-in through AIC flags, and certificates without AIC keep stock
  behavior unless `AIC_VERIFY_REQUIRE` is set. The patch does extend OpenSSL's
  chain signature verification for Composite ML-DSA certificates
  (`AIC_verify_x509_cert_signature()`), but it does not require AIC on a
  specific chain position. If "some cert in the chain must carry AIC" is
  required, the caller (e.g. a gateway / proxy) calls `AIC_verify_cert` for
  the relevant position inside its callback and decides.
- JSON validation of `parameters` is structural only (e.g. `max-concurrent`
  `{"max":N}`); no permission decisions are made here. Authorization is judged
  upstream using `FullID = schemeId:capabilityId`.
- Anti-replay is off by default and in-process one-shot; do not treat
  session-scoped anti-replay as a global uniqueness guarantee.
