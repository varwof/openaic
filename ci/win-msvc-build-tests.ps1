# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
#
# Build (and optionally run) the AIC C test binaries with MSVC.
# Tested with VS2013 (18.00) x64 against a static patched OpenSSL built with:
#   perl Configure VC-WIN64A no-shared no-asm enable-unit-test
#   nmake build_libs
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$OpenSSLDir,
    [string]$OutDir = '',
    [string]$VC = 'C:\Tools\VS2013',
    [string]$WindowsKits = '',
    [string]$Vectors = '',
    [switch]$Run
)
$ErrorActionPreference = 'Stop'
if (-not $OutDir) { $OutDir = Join-Path $Root 'bin' }
if (-not $WindowsKits) { $WindowsKits = Join-Path $VC 'WindowsKits\8.1' }
if (-not $Vectors) { $Vectors = Join-Path $Root 'test\vectors\out' }

$env:INCLUDE = "$VC\include;$WindowsKits\Include\um;$WindowsKits\Include\shared;$WindowsKits\Include\winrt"
$env:LIB = "$VC\lib\amd64;$WindowsKits\Lib\winv6.3\um\x64"
$env:PATH = "$VC\bin\amd64;$VC\bin;$WindowsKits\bin\x64;$env:PATH"
$env:VSLANG = '1033'

New-Item -ItemType Directory -Force $OutDir | Out-Null
$common = @(
    '/nologo', '/TC', '/O2', '/MT', '/W3', '/wd4996', '/wd4267',
    '/D_CRT_SECURE_NO_WARNINGS', '/D_CRT_NONSTDC_NO_WARNINGS',
    '/Dsnprintf=_snprintf', '/Dstrdup=_strdup',
    "/I$Root\lib", "/I$Root\lib\cjson", "/I$Root\src",
    "/I$OpenSSLDir\include", "/I$OpenSSLDir"
)
$libs = @(
    "$OpenSSLDir\libcrypto-aic.lib", "$OpenSSLDir\libssl-aic.lib",
    'ws2_32.lib', 'crypt32.lib', 'userenv.lib', 'advapi32.lib',
    'wsock32.lib', 'gdi32.lib', 'ole32.lib', 'bcrypt.lib', 'user32.lib'
)
$tests = [ordered]@{
    'aic_ext_test' = @("$Root\test\aic_ext_test.c", "$Root\lib\openaic.c", "$Root\lib\cjson\cJSON.c")
    'aic_chain_test' = @("$Root\test\aic_chain_test.c", "$Root\lib\openaic.c", "$Root\lib\cjson\cJSON.c")
    'aic_tls_test' = @("$Root\test\aic_tls_test.c")
    'aic_pqc_tls_test' = @("$Root\test\aic_pqc_tls_test.c")
    'aic_lifecycle_test' = @("$Root\test\aic_lifecycle_test.c")
    'principal_store_test' = @("$Root\test\principal_store_test.c", "$Root\src\aick_principal.c")
    'replay_store_test' = @("$Root\test\replay_store_test.c", "$Root\src\aick_replay_file.c")
}
Set-Location $Root
$failed = $false
foreach ($name in $tests.Keys) {
    $exe = Join-Path $OutDir "$name.exe"
    $log = Join-Path $OutDir "$name.build.log"
    $argsList = $common + @("/Fe:$exe") + $tests[$name] + @('/link') + $libs
    & cl @argsList *> $log
    if ($LASTEXITCODE -ne 0) {
        Write-Host "BUILD_FAIL $name"
        Get-Content $log -Tail 20
        $failed = $true
        continue
    }
    Write-Host "BUILD_OK $name"
    if ($Run) {
        $out = Join-Path $OutDir "$name.run.log"
        & $exe $Vectors *> $out
        if ($LASTEXITCODE -ne 0) {
            Write-Host "RUN_FAIL $name exit=$LASTEXITCODE"
            Get-Content $out -Tail 20
            $failed = $true
        } else {
            Write-Host "RUN_OK $name"
        }
    }
}
if ($failed) { exit 1 }
