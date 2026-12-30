# Windows build notes (preview)

Two toolchains have been exercised for the C SDK on Windows Server 2022 /
WinPE test VMs:

1. **MinGW-w64 cross-build** (`make win-cross` on Linux, `ci/win-cross-build.sh`):
   static patched OpenSSL + AIC test binaries.
2. **MSVC 2013 (VS2013 portable, x64)** native static build, via
   `ci/win-msvc-build-tests.ps1`.

Neither is a DLL/installer release yet.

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

## Verified on Windows Server 2022 (winpe-test, VC2013)

All seven static test binaries built and passed on the Windows host:

- `aic_ext_test` (AIC DER/JSON/verify/RequirePQC)
- `aic_chain_test` (chain/TLS flags/principal callback/replay store)
- `aic_tls_test` (TLS/mTLS/resumption policy/early data)
- `aic_pqc_tls_test` (ML-DSA chain + X25519MLKEM768 + Composite DA)
- `aic_lifecycle_test` (CRL + principal validity/check_time)
- `principal_store_test` (principal chain/CRL/OCSP lookup)
- `replay_store_test` (file-backed replay store incl. TTL, Windows path)

The same suites also passed with the MinGW-w64 cross-build on Windows Server
2022 (ws2022).

## Not yet supported on Windows

- Shared libraries (DLLs), import libs, MSVC packaging/pdb signing;
- `aick_nonce_file` has no Windows multi-process file lock yet (single-process only);
- Windows-native socket/TLS interop test and CI runners;
- Builds with newer MSVC toolsets (expected to be easier; untested here).
