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

- Single-process deployments may use the built-in bounded replay cache
  (open-addressed hash table keyed with per-context random hash keys, max
  65536 live nonces, fail-closed at the bound) with a TTL
  (`AIC_replay_set_ttl`). Set the TTL to at least the DA
  validity/acceptance window.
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
- Reference external replay stores:
  - `aick_replay_file_new()` / `aick_replay_file_check()` in
    `<openaic/aick_replay_file.h>` implements an atomic per-nonce file store
    (O_EXCL + mtime TTL) for single-host or shared-filesystem multi-process use.
  - `aick_replay_redis_new()` / `aick_replay_redis_check()` in
    `<openaic/aick_replay_redis.h>` implements a distributed Redis store using
    atomic `SET key 1 NX PX ttl_ms`; `+OK` means fresh, nil/connection/error
    means replay or store failure (fail closed). It supports optional Redis
    `AUTH`, configurable bounded per-store connection pool and nonblocking
    connect + socket send/recv timeout (with one fresh-connection retry on
    stale sockets) and,
    via `aick_replay_redis_new_ex()`, TLS/mTLS with server certificate +
    hostname verification enabled by default.
  - SQLite reference adapter: `examples/replay_store_sqlite.c` /
    `examples/replay_store_sqlite.h` implements the callback with a
    `UNIQUE(nonce)` primary key and atomic
    `INSERT ... ON CONFLICT(nonce) DO UPDATE ... WHERE expires_at <= now`
    upsert, busy timeout and opportunistic expiry cleanup; built/tested in CI
    (`make test-sql`). It targets single-host or shared-local-filesystem use.
  - PostgreSQL reference adapter: `examples/replay_store_postgres.c` /
    `examples/replay_store_postgres.h` (libpq) uses
    `INSERT ... ON CONFLICT (nonce) DO UPDATE ... WHERE expires_at <= server
    time RETURNING 1` with server-clock expiry, a bounded per-store connection
    pool (4 idle connections) and retry on connection/query failure; built and
    tested against a PostgreSQL 16 service in CI (`make test-postgres`).
  - MySQL/MariaDB reference adapter: `examples/replay_store_mysql.c` /
    `examples/replay_store_mysql.h` (libmariadb/libmysqlclient) uses a
    transactional delete-expired + `INSERT IGNORE` with a
    `VARBINARY(128)` primary key and server-clock expiry, a bounded per-store
    connection pool (4 idle connections), and retries deadlock/lock-timeout
    failures (up to 3 attempts); built and tested against a MariaDB 11 service
    in CI (`make test-mysql`).
  - SQLite adapter reuses a per-store, mutex-serialized SQLite connection and
    retries failed transactions with a fresh connection; ASan/UBSan smoke is
    run in CI (`make test-sql-asan`).
  - All SQL stores must use TTL at least the DA validity/acceptance window and
    fail closed on connection or transaction errors.
