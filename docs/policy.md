# Critical-AIC, PQC and state policy (preview)

This page records the deployment policy that pairs with the verification
behaviour in `docs/verify.md` and the SDK notes in `docs/sdk.md`.

## Critical AIC issuance

- **Default: `critical=false`.** Current spec/signing flows emit non-critical
  AIC (`docs/config.md`, `test/vectors/out/aic-good.pem`).
- Use `critical=true` only when every relying party is known to handle AIC
  correctly (patched OpenSSL here, or another implementation with equivalent
  critical-extension support). A stock X.509 verifier rejects an unknown
  critical extension; that is useful fail-closed behaviour for closed
  deployments, but breaks mixed/legacy peers.
- Critical AIC is verified automatically during `X509_verify_cert()` / TLS.
  This is not a substitute for policy flags: non-critical AIC still needs
  `AIC_VERIFY_DEFAULT`, and missing AIC still needs `AIC_VERIFY_REQUIRE`.
- In OpenSSL config files, the critical flag is the standard `critical,`
  prefix on the value:

  ```ini
  [ aic ]
  aic = critical,@aicbody
  ```

  (Non-critical issuance uses `aic = @aicbody`; see `docs/config.md`.)

## PQC profiles

| Profile | Verification flags | Requirements |
|---|---|---|
| Classical-compatible (default) | `AIC_VERIFY_DEFAULT` | DA signature may be ECDSA/RSA/Ed25519/ML-DSA/Composite as declared; chain signatures follow OpenSSL. |
| PQC-required | `AIC_VERIFY_DEFAULT \| AIC_VERIFY_REQUIRE_PQC` | DA signature, agent certificate outer signature + subject key, and principal certificate outer signature + subject key must all be ML-DSA or Composite ML-DSA. |
| PQC-required + presence | above plus `AIC_VERIFY_REQUIRE` | Certificates without AIC are rejected rather than falling back to stock X.509. |
| Fresh-session PQC-required | AIC flags already do this by default; explicit `SSL_CTX_set_aic_resumption_policy(ctx, AIC_RESUMPTION_DISABLE)` also works | Every connection performs a full handshake and re-runs chain/AIC verification. |

- Accepted PQC algorithms are ML-DSA-44/65/87 and all Composite ML-DSA
  instantiations implemented by the patch; algorithm OIDs and parameters must
  match between SPKI and DA signature (no silent downgrade).
- TLS 1.3 key exchange defaults to `X25519MLKEM768` in the patched OpenSSL
  build; deployments may pin groups via `SSL_CTX_set1_groups_list()`.
- `AIC_VERIFY_REQUIRE_PQC` is fail-closed; do not combine it with algorithm
  exemption flags.

## Replay and session state

- Single-process deployments may use the built-in bounded replay cache with a
  TTL (`AIC_replay_set_ttl`). Set the TTL to at least the DA validity/acceptance
  window.
- Principal certificate lifecycle: AIC verifies the principal certificate's
  validity window; the reference helper `aick_principal_store_*` /
  `aick_principal_lookup()` (`<openaic/aick_principal.h>`) additionally
  validates chain/CRL/optional OCSP. Production deployments can use it or
  replace it with their PKI callback; trust anchors and rotation remain a
  deployment responsibility. Leaf revocation follows OpenSSL chain
  verification (`X509_V_FLAG_CRL_CHECK` + CRLs in the store).
- Multi-instance or restart-surviving deployments must provide an external
  store through `AIC_replay_set_store()`; callback errors are fail-closed.
  The store is responsible for atomic check-and-insert and expiry.
- Session resumption/tickets reuse a previously verified session and skip
  certificate/AIC verification for the resumption handshake. Enabling AIC
  verification (`SSL_CTX_set_aic_verify` / `SSL_set_aic_verify` with non-zero
  flags) disables session caching, tickets and early data by default, and the
  client/server handshake paths refuse resumption when AIC flags are set or
  the resumption policy is `AIC_RESUMPTION_DISABLE`.
- `AIC_RESUMPTION_ALLOW` is an explicit opt-out that must be configured on the
  SSL_CTX (via `SSL_CTX_set_aic_resumption_policy`) before setting AIC flags;
  only use it if the deployment accepts that resumed sessions skip fresh AIC
  verification.
- Reference external replay store: `aick_replay_file_new()` /
  `aick_replay_file_check()` in `<openaic/aick_replay_file.h>` implements a
  POSIX file-backed store (O_EXCL atomic per-nonce files + mtime TTL) for
  single-host or shared-filesystem multi-process use. Distributed deployments
  should use an atomic shared store (e.g. Redis `SET key NX PX ttl` or SQL
  transaction) with equivalent fail-closed semantics.
