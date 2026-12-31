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
    [string]$VC = '',
    [string]$WindowsKits = '',
    [string]$Vectors = '',
    [switch]$Run
)
. (Join-Path $PSScriptRoot 'win-msvc-env.ps1')
$ErrorActionPreference = 'Stop'
if (-not $OutDir) { $OutDir = Join-Path $Root 'bin' }
if (-not $Vectors) { $Vectors = Join-Path $Root 'test\vectors\out' }

$msvcInfo = Initialize-MsvcEnvironment -VC $VC -WindowsKits $WindowsKits

New-Item -ItemType Directory -Force $OutDir | Out-Null
foreach ($dllName in @('libcrypto-3-x64-aic.dll', 'libssl-3-x64-aic.dll')) {
    $dllPath = Join-Path $OpenSSLDir $dllName
    if (Test-Path $dllPath) {
        Copy-Item $dllPath (Join-Path $OutDir $dllName) -Force
    }
}
$common = @(
    '/nologo', '/TC', '/O2', '/MT', '/W3', '/wd4996', '/wd4267',
    '/D_CRT_SECURE_NO_WARNINGS', '/D_CRT_NONSTDC_NO_WARNINGS',
    "/I$Root\lib", "/I$Root\lib\cjson", "/I$Root\src",
    "/I$OpenSSLDir\include", "/I$OpenSSLDir"
)
if ($msvcInfo.IsLegacy) { $common += @('/Dsnprintf=_snprintf', '/Dstrdup=_strdup') }
$libs = @(
    "$OpenSSLDir\libcrypto-aic.lib", "$OpenSSLDir\libssl-aic.lib",
    'ws2_32.lib', 'crypt32.lib', 'userenv.lib', 'advapi32.lib',
    'wsock32.lib', 'gdi32.lib', 'ole32.lib', 'bcrypt.lib', 'user32.lib'
)
$tests = [ordered]@{
    'aic_ext_test' = @("$Root\test\aic_ext_test.c", "$Root\lib\openaic.c", "$Root\lib\cjson\cJSON.c")
    'aic_chain_test' = @("$Root\test\aic_chain_test.c", "$Root\lib\openaic.c", "$Root\lib\cjson\cJSON.c")
    'pkcs7_ts_mldsa_test' = @("$Root\test\pkcs7_ts_mldsa_test.c")
    'aic_tls_test' = @("$Root\test\aic_tls_test.c")
    'aic_pqc_tls_test' = @("$Root\test\aic_pqc_tls_test.c")
    'aic_lifecycle_test' = @("$Root\test\aic_lifecycle_test.c")
    'principal_store_test' = @("$Root\test\principal_store_test.c", "$Root\src\aick_principal.c")
    'replay_store_test' = @("$Root\test\replay_store_test.c", "$Root\src\aick_replay_file.c")
    'replay_cache_test' = @("$Root\test\replay_cache_test.c")
    'nonce_file_test' = @("$Root\test\nonce_file_test.c", "$Root\src\aick_nonce_file.c")
}
Set-Location $Root
$extraSources = @()
if (Test-Path (Join-Path $OpenSSLDir 'libcrypto-3-x64-aic.dll')) {
    $applink = Join-Path $OpenSSLDir 'ms\applink.c'
    if (Test-Path $applink) { $extraSources += $applink }
}
$failed = $false
foreach ($name in $tests.Keys) {
    $exe = Join-Path $OutDir "$name.exe"
    $log = Join-Path $OutDir "$name.build.log"
    $argsList = $common + @("/Fe:$exe") + $tests[$name] + $extraSources + @('/link') + $libs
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
