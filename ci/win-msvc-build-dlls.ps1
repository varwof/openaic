# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
#
# Build the openaic SDK as MSVC DLLs (openaic-cjson.dll, openaic.dll,
# openaic-clc.dll) and run a DLL consumer smoke test. Expects a patched OpenSSL
# shared build (libcrypto-aic.lib/libssl-aic.lib) and source at -Root.
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$OpenSSLDir,
    [string]$OutDir = '',
    [string]$VC = 'C:\Tools\VS2013',
    [string]$WindowsKits = ''
)
$ErrorActionPreference = 'Stop'
if (-not $OutDir) { $OutDir = Join-Path $Root 'bin' }
if (-not $WindowsKits) { $WindowsKits = Join-Path $VC 'WindowsKits\8.1' }
$env:INCLUDE = "$VC\include;$WindowsKits\Include\um;$WindowsKits\Include\shared;$WindowsKits\Include\winrt"
$env:LIB = "$VC\lib\amd64;$WindowsKits\Lib\winv6.3\um\x64"
$env:PATH = "$VC\bin\amd64;$VC\bin;$WindowsKits\bin\x64;$env:PATH"
$env:VSLANG = '1033'
New-Item -ItemType Directory -Force $OutDir | Out-Null
Set-Location $Root

function Write-Def([string]$name, [string]$symbolsFile, [string]$defFile) {
    $line = "LIBRARY $name`r`nEXPORTS`r`n"
    $lines = Get-Content $symbolsFile | Where-Object { $_.Trim() -ne '' -and -not $_.StartsWith('#') }
    $lines | ForEach-Object { $line += "  $($_.Trim())`r`n" }
    Set-Content -Path $defFile -Value $line -Encoding ASCII -NoNewline
}

$common = @(
    '/nologo', '/TC', '/O2', '/MT', '/W3', '/wd4996', '/wd4267',
    '/D_CRT_SECURE_NO_WARNINGS', '/D_CRT_NONSTDC_NO_WARNINGS',
    '/Dsnprintf=_snprintf', '/Dstrdup=_strdup', '/DAICK_HAVE_OPENSSL',
    "/I$Root\lib", "/I$Root\lib\cjson", "/I$Root\src", "/I$Root\clc",
    "/I$OpenSSLDir\include", "/I$OpenSSLDir"
)
$wsLibs = @('ws2_32.lib', 'crypt32.lib', 'userenv.lib', 'advapi32.lib',
            'wsock32.lib', 'gdi32.lib', 'ole32.lib', 'bcrypt.lib', 'user32.lib')
$osslLibs = @("$OpenSSLDir\libcrypto-aic.lib", "$OpenSSLDir\libssl-aic.lib")

$defDir = Join-Path $OutDir 'def'
New-Item -ItemType Directory -Force $defDir | Out-Null

function Build-Dll([string]$name, [string[]]$sources, [string]$symbolsFile,
                   [string[]]$extraLibs) {
    $dll = Join-Path $OutDir "$name.dll"
    $implib = Join-Path $OutDir "$name.lib"
    $def = Join-Path $defDir "$name.def"
    $log = Join-Path $OutDir "$name.build.log"
    Write-Def $name $symbolsFile $def
    $argsList = $common + @('/LD', "/Fe:$dll", "/Fo:$OutDir\") + $sources +
        @('/link', "/DEF:$def", "/IMPLIB:$implib") + $extraLibs + $osslLibs + $wsLibs
    & cl @argsList *> $log
    if ($LASTEXITCODE -ne 0) {
        Write-Host "DLL_BUILD_FAIL $name"
        Get-Content $log -Tail 25
        throw "cl failed for $name"
    }
    Write-Host "DLL_BUILD_OK $name"
}

Build-Dll 'openaic-cjson' @("$Root\lib\cjson\cJSON.c") `
    "$Root\abi\libopenaic-cjson-symbols.txt" @()
$cjsonLib = Join-Path $OutDir 'openaic-cjson.lib'
$sdkSources = @("$Root\lib\openaic.c",
    "$Root\src\aick_jwt.c", "$Root\src\aick_jwk.c", "$Root\src\aick_spiffe.c",
    "$Root\src\aick_plugin.c", "$Root\src\aick_jwt_bridge.c",
    "$Root\src\aick_nonce_file.c", "$Root\src\aick_digest.c",
    "$Root\src\aick_replay_file.c", "$Root\src\aick_principal.c")
Build-Dll 'openaic' $sdkSources "$Root\abi\libopenaic-symbols.txt" @($cjsonLib)
$openaicLib = Join-Path $OutDir 'openaic.lib'
$clcSources = @("$Root\clc\clc.c", "$Root\clc\jcs.c",
    "$Root\clc\clc_profile_util.c", "$Root\clc\clc_digest.c",
    "$Root\clc\clc_time.c", "$Root\clc\clc_action.c")
Build-Dll 'openaic-clc' $clcSources "$Root\abi\libopenaic-clc-symbols.txt" `
    @($cjsonLib, $openaicLib)

$consumerLog = Join-Path $OutDir 'sdk_dll_consumer.build.log'
$consumerExe = Join-Path $OutDir 'sdk_dll_consumer.exe'
$consumerArgs = $common + @("/Fe:$consumerExe", "$Root\test\sdk_dll_consumer.c",
    '/link', "/LIBPATH:$OutDir", $openaicLib,
    (Join-Path $OutDir 'openaic-clc.lib'), $cjsonLib) + $osslLibs + $wsLibs
& cl @consumerArgs *> $consumerLog
if ($LASTEXITCODE -ne 0) {
    Get-Content $consumerLog -Tail 25
    throw "consumer build failed"
}
foreach ($dllName in @('libcrypto-3-x64-aic.dll', 'libssl-3-x64-aic.dll')) {
    Copy-Item (Join-Path $OpenSSLDir $dllName) (Join-Path $OutDir $dllName) -Force
}
Push-Location $OutDir
& $consumerExe > sdk_dll_consumer.out
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { Get-Content (Join-Path $OutDir 'sdk_dll_consumer.out'); throw 'consumer run failed' }
$out = Get-Content (Join-Path $OutDir 'sdk_dll_consumer.out')
if (-not (($out -join "`n").Contains('AIC extension required but missing')) -or
    -not (($out -join "`n").Contains('CLC-1.20'))) {
    Get-Content (Join-Path $OutDir 'sdk_dll_consumer.out')
    throw 'consumer output mismatch'
}
Write-Host 'DLL_CONSUMER_OK'
