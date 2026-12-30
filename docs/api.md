# API and ABI notes (preview)

## Version

- OpenSSL baseline: `OPENSSL_AIC_BASELINE` / `AIC_openaic_version()`
- SDK version: `OPENAIC_VERSION` (default `3.5.10+aic.0`, packaging)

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

## ABI snapshot

- `abi/libcrypto-aic-symbols.txt`, `abi/libssl-aic-symbols.txt` — exported
  patched-OpenSSL AIC symbols (all versioned `OPENSSL_3.5.0`);
- `abi/libopenaic-symbols.txt`, `abi/libopenaic-clc-symbols.txt` — exported
  SDK library symbols;
- `make check-abi` compares built libraries against these lists and verifies
  the `libopenaic*.so.0` SONAMEs; intentional ABI changes update the lists.

## Stability

This is preview ABI/API. No long-term compatibility guarantee yet.

## Release naming

- Base: OpenSSL `3.5.10`
- SDK patch/build: `3.5.10+aic.<n>` (default `OPENAIC_VERSION := 3.5.10+aic.0`)
- `make dist-sdk` creates `build/dist/openaic-$(OPENAIC_VERSION).tar.gz`
  (headers, libraries, CLI, pkg-config/CMake metadata, docs) plus
  `.sha256`, with isolated `/usr/local/openaic` prefix (headers under
  `/usr/local/openaic/include/openssl`, avoiding system OpenSSL headers);
- `make check-dist` verifies the archive checksum, required files, metadata
  paths, SBOM/build-info and compiles/runs a consumer against the extracted SDK;
- `make sbom` content is also written as `build/dist/openaic-*.cdx.json`
  (CycloneDX 1.5) and `share/doc/openaic/{SBOM.json,BUILD-INFO.txt}` in the
  archive;
- `make sign-dist SIGNING_KEY=<gpg key id>` creates
  `build/dist/openaic-*.tar.gz.asc` (GPG detached signature); releases should
  verify with `gpg --verify openaic-*.tar.gz.asc openaic-*.tar.gz`.
  Signing keys are supplied by the release operator, never committed.
- Keep patch rebased against OpenSSL 3.5 LTS security releases and rerun
  `make check-patch`, `make test-all`, `make test-openssl`, `make test-sdk`,
  `make check-abi`, `make test-asan`, `make test-fuzz` and `make test-full`
  before release.
