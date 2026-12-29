# openaic C SDK (preview)

## Shape

- Patched OpenSSL 3.5.10 (`libcrypto`/`libssl`) is the TLS/X.509 backend.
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
store used for verification. For replay protection, configure
`X509_STORE_set_aic_replay()` with an `AIC_REPLAY_CTX`.


## Notes

- TLS session resumption/tickets reuse an already-verified session and do not
  re-run `X509_verify_cert()` or AIC checks. Disable resumption if every
  connection must revalidate AIC.
- `X509_V_FLAG_IGNORE_CRITICAL` does not bypass AIC verification failures.
