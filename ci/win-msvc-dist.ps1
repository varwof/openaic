# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
#
# Package the MSVC SDK DLLs/import libs + patched OpenSSL headers + docs into
# openaic-<version>-windows-x64.zip with .sha256 and .cdx.json.
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$OpenSSLDir,
    [Parameter(Mandatory = $true)][string]$BinDir,
    [string]$OutDir = '',
    [string]$Version = '',
    [string]$DistTag = '-windows-x64',
    [string]$VC = '',
    [string]$WindowsKits = ''
)
. (Join-Path $PSScriptRoot 'win-msvc-env.ps1')
$ErrorActionPreference = 'Stop'
$msvcInfo = Initialize-MsvcEnvironment -VC $VC -WindowsKits $WindowsKits
if (-not $OutDir) { $OutDir = Join-Path $Root 'build\win-msvc\dist' }
if (-not $Version) {
    $line = Get-Content (Join-Path $Root 'config.mk') |
        Where-Object { $_ -match '^OPENAIC_VERSION\s*\??=' } |
        Select-Object -First 1
    if ($line -match '^OPENAIC_VERSION\s*\??=\s*(.+)$') {
        $Version = $Matches[1].Trim()
    } else {
        throw 'cannot resolve OPENAIC_VERSION from config.mk'
    }
}
Set-Location $Root

function Write-Utf8NoBom([string]$path, [string]$text) {
    $dir = Split-Path -Parent $path
    if ($dir) { New-Item -ItemType Directory -Force $dir | Out-Null }
    [System.IO.File]::WriteAllText($path, $text,
        (New-Object System.Text.UTF8Encoding($false)))
}

function Get-Sha256Hex([string]$path) {
    if (-not (Test-Path $path)) { return 'unknown' }
    return (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToLower()
}

$common = @(
    '/nologo', '/TC', '/O2', '/MT', '/W3', '/wd4996', '/wd4267',
    '/D_CRT_SECURE_NO_WARNINGS', '/D_CRT_NONSTDC_NO_WARNINGS',
    '/DAICK_HAVE_OPENSSL',
    "/I$Root\lib", "/I$Root\lib\cjson", "/I$Root\src", "/I$Root\clc",
    "/I$OpenSSLDir\include", "/I$OpenSSLDir"
)
if ($msvcInfo.IsLegacy) { $common += @('/Dsnprintf=_snprintf', '/Dstrdup=_strdup') }
$osslLibs = @("$OpenSSLDir\libcrypto-aic.lib", "$OpenSSLDir\libssl-aic.lib")
$wsLibs = @('ws2_32.lib', 'crypt32.lib', 'userenv.lib', 'advapi32.lib',
            'wsock32.lib', 'gdi32.lib', 'ole32.lib', 'bcrypt.lib', 'user32.lib')

# Build the CLI against the generated DLL import libraries.
$toolExe = Join-Path $BinDir 'openaic-tool.exe'
$toolLog = Join-Path $OutDir 'openaic-tool.build.log'
New-Item -ItemType Directory -Force $OutDir | Out-Null
$toolArgs = $common + @(
    "/Fe:$toolExe", "$Root\cmd\openaic-tool\main.c",
    '/link', "/LIBPATH:$BinDir",
    (Join-Path $BinDir 'openaic.lib'),
    (Join-Path $BinDir 'openaic-cjson.lib')
) + $osslLibs + $wsLibs
& cl @toolArgs *> $toolLog
if ($LASTEXITCODE -ne 0) {
    Get-Content $toolLog -Tail 40
    throw 'openaic-tool.exe build failed'
}
Write-Host 'WIN_TOOL_BUILD_OK'

$name = "openaic-$Version$DistTag"
$stage = Join-Path $OutDir $name
$zip = Join-Path $OutDir "$name.zip"
$shaFile = "$zip.sha256"
$sbomFile = Join-Path $OutDir "$name.cdx.json"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
if (Test-Path $zip) { Remove-Item -Force $zip }
if (Test-Path $shaFile) { Remove-Item -Force $shaFile }
if (Test-Path $sbomFile) { Remove-Item -Force $sbomFile }
New-Item -ItemType Directory -Force $stage | Out-Null
$incSsl = Join-Path $stage 'include\openssl'
$incOai = Join-Path $stage 'include\openaic'
$libDir = Join-Path $stage 'lib'
$stageBin = Join-Path $stage 'bin'
$docDir = Join-Path $stage 'share\doc\openaic'
$docZh = Join-Path $docDir 'docs\zh-CN'
foreach ($d in @($incSsl, $incOai, $libDir, $stageBin, $docDir, $docZh)) {
    New-Item -ItemType Directory -Force $d | Out-Null
}

# Headers
Get-ChildItem (Join-Path $OpenSSLDir 'include\openssl') -Filter '*.h' -File |
    Copy-Item -Destination $incSsl -Force
$headers = @(
    'lib\openaic.h', 'lib\cjson\cJSON.h',
    'src\aick.h', 'src\aick_jwk.h', 'src\aick_spiffe.h',
    'src\aick_plugin.h', 'src\aick_jwt_bridge.h', 'src\aick_nonce_file.h',
    'src\aick_digest.h', 'src\aick_replay_file.h', 'src\aick_replay_redis.h',
    'src\aick_principal.h',
    'clc\clc.h', 'clc\clc_profile.h'
)
foreach ($h in $headers) {
    Copy-Item (Join-Path $Root $h) (Join-Path $incOai (Split-Path $h -Leaf)) -Force
}

# Libraries and DLLs
Get-ChildItem $BinDir -Filter 'openaic*.lib' -File | Copy-Item -Destination $libDir -Force
foreach ($lib in @('libcrypto-aic.lib', 'libssl-aic.lib',
                   'libcrypto-aic_static.lib', 'libssl-aic_static.lib')) {
    $p = Join-Path $OpenSSLDir $lib
    if (Test-Path $p) { Copy-Item $p $libDir -Force }
}
Get-ChildItem $BinDir -Filter 'openaic*.dll' -File | Copy-Item -Destination $stageBin -Force
foreach ($dll in @('libcrypto-3-x64-aic.dll', 'libssl-3-x64-aic.dll')) {
    $p = Join-Path $OpenSSLDir $dll
    if (-not (Test-Path $p)) { throw "missing OpenSSL DLL: $p" }
    Copy-Item $p $stageBin -Force
}
Copy-Item $toolExe $stageBin -Force

# Docs + SBOM
foreach ($f in @('README.md', 'README.zh-CN.md', 'LICENSE')) {
    Copy-Item (Join-Path $Root $f) $docDir -Force
}
Get-ChildItem (Join-Path $Root 'docs') -Filter '*.md' -File |
    Copy-Item -Destination (Join-Path $docDir 'docs') -Force
Get-ChildItem (Join-Path $Root 'docs\zh-CN') -Filter '*.md' -File |
    Copy-Item -Destination $docZh -Force

$cfg = Get-Content (Join-Path $Root 'config.mk')
$opensslVer = ($cfg | Where-Object { $_ -match '^OPENSSL_VERSION\s*:=' } |
    Select-Object -First 1) -replace '^.*:=\s*', ''
$patchRel = ($cfg | Where-Object { $_ -match '^PATCH_FILE\s*:=' } |
    Select-Object -First 1) -replace '^.*:=\s*', ''
$tarball = Join-Path $Root "openssl-$opensslVer.tar.gz"
$patchPath = Join-Path $Root $patchRel
$tarSha = Get-Sha256Hex $tarball
$patchSha = Get-Sha256Hex $patchPath
$cjsonBytes = [byte[]]([System.IO.File]::ReadAllBytes((Join-Path $Root 'lib\cjson\cJSON.c')) +
                       [System.IO.File]::ReadAllBytes((Join-Path $Root 'lib\cjson\cJSON.h')))
$sha = [System.Security.Cryptography.SHA256]::Create()
$cjsonSha = -join ($sha.ComputeHash($cjsonBytes) | ForEach-Object { $_.ToString('x2') })
$gitRev = (& git -C $Root rev-parse --short HEAD 2>$null | Out-String).Trim()
if (-not $gitRev) { $gitRev = 'unknown' }
$buildDate = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')

$buildInfo = @"
openaic_version: $Version
openssl_baseline: $opensslVer
openssl_tarball: openssl-$opensslVer.tar.gz
openssl_tarball_sha256: $tarSha
aic_patch: $($patchRel -replace '\\','/')
aic_patch_sha256: $patchSha
cjson_vendored_sha256: $cjsonSha
git_revision: $gitRev
build_date_utc: $buildDate
compiler: cl
"@
Write-Utf8NoBom (Join-Path $docDir 'BUILD-INFO.txt') $buildInfo
$sbom = @"
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "timestamp": "$buildDate",
    "component": {
      "type": "library",
      "name": "openaic",
      "version": "$Version",
      "description": "AIC + CLC C SDK on patched OpenSSL $opensslVer"
    },
    "properties": [
      { "name": "openaic:git_revision", "value": "$gitRev" }
    ]
  },
  "components": [
    {
      "type": "library",
      "name": "openssl",
      "version": "$opensslVer",
      "purl": "pkg:generic/openssl@$opensslVer",
      "properties": [
        { "name": "openaic:source_sha256", "value": "$tarSha" },
        { "name": "openaic:aic_patch_sha256", "value": "$patchSha" }
      ]
    },
    {
      "type": "library",
      "name": "cJSON",
      "version": "vendored",
      "properties": [
        { "name": "openaic:source_sha256", "value": "$cjsonSha" }
      ]
    }
  ]
}
"@
Write-Utf8NoBom (Join-Path $docDir 'SBOM.json') $sbom
Write-Utf8NoBom $sbomFile $sbom

$installTxt = @"
openaic SDK $Version (preview) - Windows x64 MSVC
Extract this archive to an isolated prefix and add its bin directory to PATH.
Headers are under include/openssl (patched OpenSSL) and include/openaic.
Import libraries are in lib/; runtime DLLs are in bin/.
Patched OpenSSL libraries are libcrypto-aic/libssl-aic; do not mix with system OpenSSL in one process.
"@
Write-Utf8NoBom (Join-Path $docDir 'INSTALL.txt') $installTxt

# Verify required files before zipping.
$required = @(
    'include\openssl\aic.h', 'include\openaic\openaic.h', 'include\openaic\clc.h',
    'lib\libcrypto-aic.lib', 'lib\libssl-aic.lib',
    'lib\openaic.lib', 'lib\openaic-clc.lib', 'lib\openaic-cjson.lib',
    'bin\libcrypto-3-x64-aic.dll', 'bin\libssl-3-x64-aic.dll',
    'bin\openaic.dll', 'bin\openaic-clc.dll', 'bin\openaic-cjson.dll',
    'bin\openaic-tool.exe',
    'share\doc\openaic\LICENSE', 'share\doc\openaic\SBOM.json',
    'share\doc\openaic\BUILD-INFO.txt'
)
foreach ($rel in $required) {
    if (-not (Test-Path (Join-Path $stage $rel))) {
        throw "Windows dist missing $rel"
    }
}

Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal -Force
$zipHash = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower()
Write-Utf8NoBom $shaFile "$zipHash  $name.zip`n"

# Re-open the archive and confirm key entries survived packaging.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
try {
    $names = @($archive.Entries | ForEach-Object { $_.FullName -replace '\\', '/' })
} finally {
    $archive.Dispose()
}
foreach ($want in @('bin/openaic.dll', 'bin/openaic-tool.exe', 'include/openaic/openaic.h',
                    'lib/libcrypto-aic.lib', 'share/doc/openaic/SBOM.json')) {
    if (-not ($names -contains $want)) {
        throw "Windows dist zip missing entry $want"
    }
}
Write-Host "WIN_DIST_OK $name.zip ($((Get-Item $zip).Length) bytes)"
