# API and ABI notes (preview)

## Version

- OpenSSL baseline: `OPENSSL_AIC_BASELINE` / `AIC_openaic_version()`
- SDK version: `OPENAIC_VERSION` (packaging)

`AIC_openaic_version()` returns the OpenSSL baseline string plus `+aic`.

## Public C headers

- OpenSSL AIC API: `<openssl/aic.h>` (installed by patched OpenSSL)
- AIC helper layer: `<openaic/openaic.h>`
- AIC-JWT helpers: `<openaic/aick*.h>`
- CLC: `<openaic/clc.h>`, `<openaic/clc_profile.h>`

## Public vs internal symbols

Public API is the declarations in `<openssl/aic.h>` and the `openaic`/`clc`
headers. Some AIC symbols are exported from libcrypto for internal linkage or
compatibility but are not part of the supported public API unless declared in
`<openssl/aic.h>`.

Currently exported but internal (not public API): `AIC_verify_chain_ctx`,
`AIC_cert_has_composite_spki`, `AIC_check_composite_sig_alg_match`.

## Stability

This is preview ABI/API. No long-term compatibility guarantee yet.


## Release naming (suggested)

- Base: OpenSSL `3.5.10`
- SDK patch/build: `3.5.10+aic.<n>`
- Keep patch rebased against OpenSSL 3.5 LTS security releases and rerun
  OpenSSL tests + AIC/CLC/TLS suites before release.
