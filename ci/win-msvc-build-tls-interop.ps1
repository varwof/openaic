# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
#
# Build test/tls_interop.c with MSVC against static patched OpenSSL.
param(
    [string]$Root = '',
    [Parameter(Mandatory = $true)][string]$OpenSSLDir,
    [string]$OutDir = '',
    [string]$VC = '',
    [string]$WindowsKits = ''
)
. (Join-Path $PSScriptRoot 'win-msvc-env.ps1')
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
if (-not $OutDir) { $OutDir = Join-Path $Root 'build\win-msvc\bin' }
$msvcInfo = Initialize-MsvcEnvironment -VC $VC -WindowsKits $WindowsKits
New-Item -ItemType Directory -Force $OutDir | Out-Null

$common = @(
    '/nologo', '/TC', '/O2', '/MT', '/W3', '/wd4996', '/wd4267',
    '/D_CRT_SECURE_NO_WARNINGS', '/D_CRT_NONSTDC_NO_WARNINGS',
    '/DAICK_HAVE_OPENSSL',
    "/I$Root\lib", "/I$Root\lib\cjson", "/I$Root\src",
    "/I$OpenSSLDir\include", "/I$OpenSSLDir"
)
if ($msvcInfo.IsLegacy) { $common += @('/Dsnprintf=_snprintf', '/Dstrdup=_strdup') }
$exe = Join-Path $OutDir 'tls_interop.exe'
$log = Join-Path $OutDir 'tls_interop.build.log'
$libs = @(
    "$OpenSSLDir\libcrypto-aic.lib", "$OpenSSLDir\libssl-aic.lib",
    'ws2_32.lib', 'crypt32.lib', 'userenv.lib', 'advapi32.lib',
    'wsock32.lib', 'gdi32.lib', 'ole32.lib', 'bcrypt.lib', 'user32.lib'
)
$argsList = $common + @("/Fe:$exe", "$Root\test\tls_interop.c", '/link') + $libs
& cl @argsList *> $log
if ($LASTEXITCODE -ne 0) {
    Get-Content $log -Tail 40
    throw 'tls_interop build failed'
}
Write-Host "TLS_INTEROP_BUILD_OK $exe"
