# Windows build notes (preview)

Two toolchains have been exercised for the C SDK on Windows Server 2022 /
WinPE test VMs and in GitHub Actions (`windows-latest`, MSVC with Go-generated
vectors):

1. **MinGW-w64 cross-build** (`make win-cross` on Linux, `ci/win-cross-build.sh`):
   static patched OpenSSL + AIC test binaries.
2. **MSVC (VS2013 and VS2022) x64** native builds, via
   `ci/win-msvc-build-tests.ps1` (static tests),
   `ci/win-msvc-build-dlls.ps1` (DLLs + consumer smoke) and
   `ci/win-msvc-dist.ps1` (SDK zip).

GitHub Actions runs both `windows` (eight MSVC C test suites plus live
C↔Go/Java/.NET TLS 1.3 interop) and `windows-dll` (shared patched OpenSSL +
`openaic*.dll` + DLL consumer smoke); the release workflow packages
`openaic-<version>-windows-x64.zip`.

## MSVC build procedure (tested with VS2013 18.00)

Prerequisites on the Windows host:

- VC2013 `cl.exe`/`lib.exe`/`nmake.exe` (x64) and Windows SDK 8.1 headers/libs;
- a **native Windows Perl** for OpenSSL `Configure` (MSYS2 `usr/bin/perl` is
  Cygwin Perl and is rejected by OpenSSL for `VC-WIN64A`; the native
  `mingw64/bin/perl.exe` from `mingw-w64-x86_64-perl` works);
- the OpenSSL 3.5.10 tarball extracted and `patch/openssl-3.5.10-aic.patch`
  applied.

Build output names carry the `-aic` suffix by default:
`libcrypto-3-x64-aic.dll`/`libssl-3-x64-aic.dll`, import libraries
`libcrypto-aic.lib`/`libssl-aic.lib`, and static libraries
`libcrypto-aic_static.lib`/`libssl-aic_static.lib` (the SDK test script links
`libcrypto-aic.lib`/`libssl-aic.lib` in shared mode and the static names in
`no-shared` mode as appropriate).

```bat
set PATH=C:\Tools\VS2013\bin\amd64;C:\Tools\VS2013\bin;C:\Tools\VS2013\WindowsKits\8.1\bin\x64;C:\Tools\msys64\mingw64\bin;%PATH%
set INCLUDE=C:\Tools\VS2013\include;C:\Tools\VS2013\WindowsKits\8.1\Include\um;C:\Tools\VS2013\WindowsKits\8.1\Include\shared;C:\Tools\VS2013\WindowsKits\8.1\Include\winrt
set LIB=C:\Tools\VS2013\lib\amd64;C:\Tools\VS2013\WindowsKits\8.1\Lib\winv6.3\um\x64
cd openssl-3.5.10
perl Configure VC-WIN64A no-shared no-asm enable-unit-test
nmake /nologo build_libs
```

Then build/run the tests from the `openaic` source tree:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\ci\win-msvc-build-tests.ps1 -Root C:\work\openaic-msvc `
    -OpenSSLDir C:\work\openaic-openssl -Run
```

The script forces `/MT`, links
`libcrypto-aic.lib libssl-aic.lib ws2_32.lib crypt32.lib userenv.lib advapi32.lib
wsock32.lib gdi32.lib ole32.lib bcrypt.lib user32.lib`, and works around
VS2013's missing C99 `snprintf`/`strdup` with `/Dsnprintf=_snprintf
/Dstrdup=_strdup` (tests only; newer MSVC does not need these defines).

## MSVC DLL build (preview)

Configure OpenSSL with `shared` instead of `no-shared`:

```bat
perl Configure VC-WIN64A shared no-asm enable-unit-test
nmake /nologo build_libs
```

Outputs: `libcrypto-3-x64-aic.dll`, `libssl-3-x64-aic.dll`, import libraries
`libcrypto-aic.lib`/`libssl-aic.lib`, static libraries
`libcrypto-aic_static.lib`/`libssl-aic_static.lib`.

Build the SDK DLLs (`openaic-cjson.dll`, `openaic.dll`, `openaic-clc.dll`) and
a DLL consumer smoke test:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\ci\win-msvc-build-dlls.ps1 -Root C:\work\openaic-msvc-dll `
    -OpenSSLDir C:\work\openaic-openssl-dll
```

The script generates `.def` files from `abi/*-symbols.txt`, copies the
`libcrypto-3-x64-aic.dll`/`libssl-3-x64-aic.dll` runtime DLLs next to the
consumer, and verifies `AIC extension required but missing` + `CLC-1.20` output.
Applications linking the OpenSSL DLLs must include `ms/applink.c` (OpenSSL's
`OPENSSL_Applink` requirement for stdio FILE* crossing the DLL boundary); the
MSVC test script adds it automatically for shared builds.

## Verified on Windows Server 2022 (winpe-test, VC2013)

All eight static test binaries built and passed on the Windows host:

- `aic_ext_test` (AIC DER/JSON/verify/RequirePQC)
- `aic_chain_test` (chain/TLS flags/principal callback/replay store)
- `aic_tls_test` (TLS/mTLS/resumption policy/early data)
- `aic_pqc_tls_test` (ML-DSA chain + X25519MLKEM768 + Composite DA)
- `aic_lifecycle_test` (CRL + principal validity/check_time)
- `principal_store_test` (principal chain/CRL/OCSP lookup)
- `replay_store_test` (file-backed replay store incl. TTL, Windows path)
- `nonce_file_test` (nonce file add/replay + multi-process lock contention)

Both the static `no-shared` build and the shared DLL build
(`libcrypto-3-x64-aic.dll`/`libssl-3-x64-aic.dll`) pass the same eight test
suites; `win-msvc-build-dlls.ps1` also builds and runs the SDK DLL consumer
(`openaic-cjson.dll` + `openaic.dll` + `openaic-clc.dll`).

The same suites also passed with the MinGW-w64 cross-build on Windows Server
2022 (ws2022).

## Windows SDK zip (preview)

`ci/win-msvc-dist.ps1` assembles `openaic-<version>-windows-x64.zip` with:

- `include/openssl/*.h` (patched OpenSSL headers) and `include/openaic/*.h`
- `lib/libcrypto-aic.lib`, `lib/libssl-aic.lib` (import libraries) and
  `openaic.lib`/`openaic-clc.lib`/`openaic-cjson.lib`
- `bin/libcrypto-3-x64-aic.dll`, `bin/libssl-3-x64-aic.dll`,
  `bin/openaic*.dll` and `bin/openaic-tool.exe`
- `share/doc/openaic/` docs, `BUILD-INFO.txt`, `SBOM.json`

and writes a `.zip.sha256` and CycloneDX `.cdx.json`.

## Windows TLS interop (preview)

`ci/win-msvc-build-tls-interop.ps1` builds `tls_interop.exe` against static
patched OpenSSL and `ci/win-tls-interop.ps1` runs live TLS 1.3 handshakes
between the C AIC-verifying peer and standard Go/Java/.NET peers in both
directions (C client/server, Go client/server, Java client/server, .NET
client/server). The .NET peer reimports PEM certificates as PKCS#12 on
Windows so Schannel has a usable persisted key handle.

`aick_nonce_file` uses `flock()` on POSIX and `LockFileEx()` on Windows; the
`nonce_file_test` suite exercises multi-process contention on the same store.

## Not yet supported on Windows

- MSVC installer/Authenticode signing and PDB distribution;
- Windows ARM64 builds;
- Windows CI for the SQLite/Redis/PostgreSQL/MySQL replay adapters (their
  sources are compiled in the DLL build, but runtime service tests are
  currently Linux-only).
