# OpenSSL 3.5 LTS AIC patch (patch/)

## The single patch file

`patch/openssl-3.5.10-aic.patch` is the only distributable artifact. Against
the **OpenSSL 3.5.10 release tarball** source tree it makes these changes:

| File | Change |
|------|--------|
| `crypto/objects/objects.txt` | adds `1 3 6 1 4 1 66257 1 1 : aic : AIC` |
| `crypto/objects/obj_mac.num` | regenerated: `AIC` → `NID 1487` (`objects.pl -n`) |
| `include/openssl/obj_mac.h` | regenerated: `SN_AIC`/`LN_AIC`/`NID_AIC 1487`/`OBJ_AIC` |
| `crypto/objects/obj_dat.h` | regenerated: OID serialized bytes + `nid_objs`/`sn_objs`/`ln_objs`/`obj_objs` |
| `crypto/objects/obj_xref.h` | regenerated (copyright year only) |
| `crypto/pkcs7/pk7_doit.c` | verifies signed attributes for no-prehash signers (ML-DSA / Ed25519) via one-shot `EVP_DigestVerify`, fixing PKCS#7 / RFC 3161 `ts -verify` on PQC TimeStampTokens |
| `crypto/x509/ext_dat.h` | appends `extern const X509V3_EXT_METHOD ossl_v3_aic;` |
| `crypto/x509/standard_exts.h` | appends `&ossl_v3_aic` at the end of `standard_exts[]` (highest NID, keeps ascending order) |
| `crypto/x509/v3_aic.c` (new) | extension method: ASN.1 templates, d2i/i2d, printing, config v2i/i2v (see `../src/v3_aic.c`, maintained in sync) |
| `crypto/x509/aic_verify.c` (new) | verification hooks: DA verify (incl. ML-DSA / Composite ML-DSA), SPKI cross-check, X.509 signature helper, replay cache (see `../src/aic_verify.c`) |
| `crypto/x509/v3_aic.h` (new) | see `../src/v3_aic.h` |
| `crypto/x509/aic_verify.h` (new) | see `../src/aic_verify.h` |
| `crypto/x509/x509_vfy.c` | routes chain signature verification through `AIC_verify_x509_cert_signature`; skips composite SPKIs in EC-parameter/key-level checks |
| `crypto/x509/v3_purp.c` | recognizes Composite ML-DSA issuer SPKI / subject signature algorithm matching |
| `crypto/x509/build.info` | adds `v3_aic.c aic_verify.c` |
| `Configurations/platform/{Unix,Windows,mingw}.pm` | appends the `-aic` shlib variant to shared/static/import library names, SONAMEs and symlinks (e.g. `libcrypto-aic.so.3`, `libcrypto-aic.a`, `libcrypto-aic.lib`, `libcrypto-3-x64-aic.dll`) so patched OpenSSL cannot be confused with system `libcrypto`/`libssl` |
| `Configurations/shared-info.pl` | uses `@rpath` as the macOS `install_name` base for `libcrypto-aic`/`libssl-aic` dylibs, keeping SDK and build-tree binaries relocatable |
| `util/libcrypto.num` | exports 67 AIC symbols (ordinals 6055–6121) |

## Why a patch and not a provider

- For a custom X.509 extension to be printed by `openssl x509 -text` and
  generated from config `v2i`, it must be registered in `standard_exts[]`
  (compiled into libcrypto);
- a provider cannot hook into the `X509V3_EXT_METHOD` table, nor touch
  verification-layer semantics hooks.

## Version strategy

- Built libraries are named `libcrypto-aic` / `libssl-aic` (SONAME/filename,
  import/static library and symlinks all carry `-aic`); consumers link with
  `-lcrypto-aic -lssl-aic` and the patched OpenSSL installs alongside system
  OpenSSL without file/SONAME collisions. Same-process mixing remains
  unsupported regardless of the distinct names.
- Only **3.5 LTS** is targeted (baseline 3.5.10, supported until 2030-04-08).
  The patch corresponds strictly to the tag; on an OpenSSL patch release,
  regenerate the `git diff` and rerun the full test suite.
- If 3.0 LTS is ever needed: x509 differs very little between 3.0/3.5, so a
  separate `openssl-3.0-*.patch` can be produced by `git cherry-pick`.

## Builds from the patch and the surgery tree

`make build` (and `make test-aic`) extract the pristine **OpenSSL 3.5.10 release
tarball** into `patch-dir/` and apply `patch/openssl-3.5.10-aic.patch` directly.
The patch is therefore the build source of truth and `make build` always uses
the latest distributable artifact.

`openssl-src/` is an optional separate git repository used by maintainers to
author and regenerate the patch:

- `openssl-3.5.10-base` tag = pristine 3.5.10 baseline (tarball extracted,
  `git add -A`); do not base the surgery tree on an older 3.5.x release;
- subsequent commits = the AIC surgery (synced from this repo's `src/` plus the
  `x509_vfy.c` / `v3_purp.c` hooks), merged onto the 3.5.10 baseline;
- `make gen-patch` runs `git diff --binary openssl-3.5.10-base..HEAD` to produce
  the unified patch.

Maintainers keep a local backup of the surgery tree; build targets do not
depend on it.

```sh
make build test           # pristine tarball + patch, full validation
make test-aic             # pristine tarball + patch + AIC/PQC vectors
make gen-patch            # regenerate patch/openssl-3.5.10-aic.patch
git apply --check patch/openssl-3.5.10-aic.patch   # verify against pristine 3.5.10
```

## Maintenance notes (lessons learned)

### Serial build (-j1)

OpenSSL's parallel make compiles the same `.c` as both `libcrypto-lib-*` and
`libcrypto-shlib-*`, which race on the same `.d.tmp` and often fail with
`mv: cannot stat '*.d.tmp'`. **Build with `-j1`**; the test phase of `make
test` may run in parallel.

### OID regeneration

Equivalent to `make update`'s `generate_crypto_objects`, but `obj_mac.num`
must be written to a temp file first and then `mv`-ed — a direct `>` redirect
truncates the input and renumbers every NID:

```sh
perl crypto/objects/objects.pl -n crypto/objects/objects.txt crypto/objects/obj_mac.num > /tmp/num && mv /tmp/num crypto/objects/obj_mac.num
perl crypto/objects/objects.pl   crypto/objects/objects.txt crypto/objects/obj_mac.num > /tmp/h
perl crypto/objects/obj_dat.pl   /tmp/h > crypto/objects/obj_dat.h
perl crypto/objects/objxref.pl   crypto/objects/obj_mac.num crypto/objects/obj_xref.txt > crypto/objects/obj_xref.h
sed -e '1,8d' crypto/objects/obj_compat.h >> /tmp/h && mv /tmp/h include/openssl/obj_mac.h
```

Missing the `obj_compat.h` append loses the `DEPRECATED_3_0` section.

### Symbol export and ordinals

The `libcrypto.ld` version script's `local: *` hides new symbols, so the 67 AIC
symbols must be appended to `util/libcrypto.num` (format
`NAME<pad>N\t3_5_0\tEXIST::FUNCTION:`), then `make libcrypto.ld`
(mkdef.pl regenerates it).

- New lines must keep ordinals strictly increasing and version `3_5_0`;
- **Do not leave blank lines**: `test/recipes/02-test_ordinals.t` treats a
  blank line as invalid and fails the whole suite (a full run once failed on
  exactly this).

## Validation

- `make fetch` verifies the tarball SHA-256;
- Verify the patch does not revert upstream release changes: inspect
  `git diff openssl-3.5.10-base..HEAD` in `openssl-src/` and ensure deletions
  are only intentional edits;
- `make build` builds from a copy;
- `make check-patch` verifies the patch applies to the pristine 3.5.10
  tarball and matches the `openssl-src` surgery tree (`openssl-3.5.10-base`);
- `make test-openssl` runs targeted upstream tests (`test_x509`,
  `test_internal_x509`, `test_verify`, `test_ssl`, `test_sslapi`,
  `test_ordinals`);
- `test/pkcs7_ts_mldsa_test.c` (run by `make test-aic`) verifies an ML-DSA-65
  `TimeStampResponse` and its detached `TimeStampToken` through the PKCS#7/TS
  path and rejects a tampered response; the fixture is produced by the Go core
  TSA because OpenSSL cannot yet sign PKCS#7 with ML-DSA;
- `make test-asan` (`ci/asan.sh`) builds patched OpenSSL with ASan+UBSan
  (`no-shared`) and runs the AIC/AIC-TLS/PQC-TLS tests;
- `make test-full` runs the complete OpenSSL upstream test suite;
- `make test-fuzz` runs short libFuzzer/ASan/UBSan smoke tests on AIC DER
  parsing, config `v2i` parsing and X.509/AIC verification (after
  `make test-asan`);
- `ci/build.sh` runs `make check-patch`, `make test-all`, `make test-openssl`
  and `make test-sdk`;
- full `make test` runs OpenSSL's upstream test suite plus the openaic tests.
