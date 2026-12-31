# openaic C SDK (preview)

## Shape

- Patched OpenSSL 3.5.10 (`libcrypto-aic`/`libssl-aic`) is the TLS/X.509 backend.
  The `-aic` library/import-library/SONAME suffix distinguishes it from system
  OpenSSL; do not mix both OpenSSL builds in the same process. The dist
  archive installs under the isolated `/usr/local/openaic` prefix (headers in
  `/usr/local/openaic/include/openssl`) so system `/usr/include/openssl` is not
  shadowed.
- `libopenaic` provides AIC-JWT/JWK/SPIFFE/plugin helpers.
- `libopenaic-clc` provides CLC core/profile helpers (no OpenSSL dependency).
- `openaic-tool` is the CLI.

The patched OpenSSL build must not be mixed with a system OpenSSL in the same
process.

## Build and install

```sh
make fetch
make build
make install-sdk DESTDIR=/tmp/openaic-sdk OPENAIC_LIBSUBDIR=lib64
```

## pkg-config

```sh
export PKG_CONFIG_PATH=/tmp/openaic-sdk$PWD/build/install/lib64/pkgconfig
pkg-config --cflags --libs openaic
```

## AIC verification

- Non-critical AIC: verified when AIC flags are configured.
- Critical AIC: verified automatically during `X509_verify_cert()` / TLS.
- Missing AIC: fails only when `AIC_VERIFY_REQUIRE` is set.

AIC-specific verify errors:
- `X509_V_ERR_AIC_MISSING`
- `X509_V_ERR_AIC_EXTENSION_INVALID`
- `X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND`
- `X509_V_ERR_AIC_PRINCIPAL_MISMATCH`
- `X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID`
- `X509_V_ERR_AIC_POLICY_INVALID`
- `X509_V_ERR_AIC_REPLAY`

Example:

```c
X509_VERIFY_PARAM_set_aic_flags(SSL_CTX_get0_param(ctx),
                                AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE);
```

Or:

```c
SSL_CTX_set_aic_verify(ctx, AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE);
```

For principal lookup, configure `X509_STORE_set_aic_principal_cb()` on the
store used for verification. A reference helper in
`<openaic/aick_principal.h>` (`aick_principal_store_new/add_trust/add_cert/
add_crl/set_ocsp_der` + `aick_principal_lookup`) validates candidate principals
against a trust store (chain, validity, CRL and optional single OCSP response)
before returning them. For replay protection, configure
`X509_STORE_set_aic_replay()` with an `AIC_REPLAY_CTX`; use
`AIC_replay_set_store()` for an external/persistent replay store and
`SSL_CTX_set_aic_resumption_policy(ctx, AIC_RESUMPTION_DISABLE)` when every
connection must run a fresh AIC verification.


## Notes

- TLS session resumption/tickets reuse an already-verified session and do not
  re-run `X509_verify_cert()` or AIC checks. Disable resumption if every
  connection must revalidate AIC.
- `X509_V_FLAG_IGNORE_CRITICAL` does not bypass AIC verification failures.

## Platform notes (preview)

Verified builds/tests on Linux x86_64 (gcc/clang) and Linux aarch64
(Raspberry Pi 5, Debian 13, gcc): `make build`, AIC/CLC/PQC-TLS/cross-language
C tests, `make test-openssl`, `make check-abi`, `make test-sdk` and `make bench`.
Preview Windows support: `make win-cross` cross-compiles patched OpenSSL and
the C test binaries with mingw-w64 (`x86_64-w64-mingw32-gcc`); the AIC
extension/chain/TLS/PQC-TLS/lifecycle/principal suites have been run
successfully on Windows Server 2022. A native MSVC 2013 x64 static build of
patched OpenSSL + tests is also verified (`docs/windows.md`,
`ci/win-msvc-build-tests.ps1`). VC2013 DLL builds
(`libcrypto-3-x64-aic.dll`/`libssl-3-x64-aic.dll` + `openaic-cjson.dll`/
`openaic.dll`/`openaic-clc.dll`) and the DLL consumer smoke are also verified
(`ci/win-msvc-build-dlls.ps1`). GitHub Actions also runs the MSVC tests on
`windows-latest`; the `windows` job also runs live C↔Go/Java/.NET TLS 1.3
interop via `ci/win-tls-interop.ps1`. Windows installer/Authenticode signing
is not yet supported; `aick_nonce_file` uses `LockFileEx()` for multi-process
locking on Windows and `aick_replay_file` works on Windows (Win32 CRT path).

macOS arm64 (GitHub-hosted macOS 26 runner, Apple clang, Go 1.26, Temurin
Java 17 and .NET 8) runs `make check-patch`, `make test-all`, `make test-sdk`,
`make check-abi` and `make check-dist` in CI: the C CLC/AIC/TLS suites,
C↔Go and C↔Java TLS 1.3 interop, C↔.NET interop, and the SDK consumer/dist
checks. SDK shared libraries are `libopenaic*.0.dylib` with `@rpath` install
names; patched OpenSSL dylibs (`libcrypto-aic.3.dylib`/`libssl-aic.3.dylib`)
use `@rpath` as well. On macOS, .NET `SslStream` uses SecureTransport, which
lacks TLS 1.3 support, so the .NET leg negotiates TLS 1.2; Linux CI validates
the .NET TLS 1.3 leg.

Real-SDK interop CI (`sdk-interop`) checks out the sibling
`varwof/aic-lib-java` and `varwof/aic-lib-dotnet` repositories and runs their
actual AIC SDKs against openaic/Go-generated certificates, DelegationAuth,
PQC/Composite certificate-chain and signature corpora (`make test-sdk-interop`).
The standard-library TLS peers remain separate transport-level tests.

Code-quality CI gates include static analysis (`cppcheck` and CodeQL),
CLC gcov coverage smoke (`make coverage-smoke`), ThreadSanitizer over the
Redis replay store (`make tsan-replay-smoke`), Valgrind memcheck over CLC and
Redis/SQLite replay (`make valgrind-smoke`), ASan/UBSan SQLite replay
(`make test-sql-asan`), a reproducible SDK dist archive check
(`make check-repro-dist`, normalized mtimes via `SOURCE_DATE_EPOCH`), and a
benchmark smoke on Linux gcc (`make bench ITERS=20`).

## Deployment and release notes (preview)

- Critical AIC is verified automatically during `X509_verify_cert()` / TLS;
  non-critical AIC requires AIC flags. Certificates without AIC keep stock
  OpenSSL behavior unless `AIC_VERIFY_REQUIRE` is set.
- Current spec/signing flows emit AIC with `critical=false`
  (`docs/config.md`); choose critical issuance only where the verifier path is
  known to run this patched OpenSSL (or another implementation with equivalent
  critical-extension handling).
- `AIC_VERIFY_REQUIRE_PQC` makes DA and certificate signatures/keys require
  ML-DSA or Composite ML-DSA; `X25519MLKEM768` is the default TLS 1.3 group
  in this OpenSSL 3.5 build.
- Default replay state is in-process (bounded cache, optional TTL via
  `AIC_replay_set_ttl()`). Multi-process/restart deduplication uses
  `AIC_replay_set_store()` with reference stores `aick_replay_file_*`
  (single-host/shared filesystem) or `aick_replay_redis_*` (distributed Redis,
  optional TLS via `aick_replay_redis_new_ex()`); SQL designs are documented in
  `docs/policy.md`.
- Enabling AIC verification via `SSL_CTX_set_aic_verify(..., flags != 0)` /
  `SSL_set_aic_verify` disables session cache, tickets and early data by
  default; the handshake paths also refuse resumption when AIC flags are set
  or `AIC_RESUMPTION_DISABLE` is configured. `AIC_RESUMPTION_ALLOW` must be set
  on the SSL_CTX before AIC flags to opt back into resumption (which then
  skips fresh AIC verification on resumed sessions).
- Micro-benchmarks: `make bench` (or `make bench ITERS=1000`) reports AIC
  verification and ML-DSA chain throughput on the current host.
- Release gate: `make check-patch`, `make test-all`, `make test-openssl`,
  `make test-sdk`, `make check-abi`, `make check-dist`, `make test-asan`,
  `make test-fuzz`, and `make test-full` for an OpenSSL release/rebase.
- Release artifacts (GitHub Release / workflow artifact `openaic-<version>`):
  `openaic-<version>-linux-x86_64.tar.gz`,
  `openaic-<version>-macos-arm64.tar.gz`,
  `openaic-<version>-windows-x64.zip`, each with `.sha256` and `.cdx.json`;
  `.asc` signatures are added when `GPG_PRIVATE_KEY` is configured.
