# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
#
# Build patched OpenSSL 3.5.10 for Windows x64 with MSVC (static by default,
# -Shared for DLL + import libraries). Downloads the tarball when absent.
param(
    [string]$BuildDir = 'build\win-msvc\openssl',
    [string]$Version = '3.5.10',
    [string]$Tarball = '',
    [string]$PatchFile = '',
    [string]$VC = '',
    [string]$WindowsKits = '',
    [switch]$Shared
)
. (Join-Path $PSScriptRoot 'win-msvc-env.ps1')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Tarball) { $Tarball = Join-Path $root "openssl-$Version.tar.gz" }
if (-not $PatchFile) { $PatchFile = Join-Path $root 'patch\openssl-3.5.10-aic.patch' }
if (-not (Test-Path $Tarball)) {
    $url = "https://github.com/openssl/openssl/releases/download/openssl-$Version/openssl-$Version.tar.gz"
    Write-Host "Downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $Tarball
}
if (-not (Test-Path $PatchFile)) { throw "missing patch: $PatchFile" }
$null = Initialize-MsvcEnvironment -VC $VC -WindowsKits $WindowsKits
$perl = Resolve-NativePerl
if (-not $perl) {
    throw 'No native Windows Perl (MSWin32) found; install Strawberry Perl or MSYS2 mingw-w64-x86_64-perl'
}

$source = if ([System.IO.Path]::IsPathRooted($BuildDir)) { $BuildDir } else { Join-Path $root $BuildDir }
$extract = "$source.extract"
if (Test-Path $source) { Remove-Item -Recurse -Force $source }
if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
New-Item -ItemType Directory -Force $extract | Out-Null
$tarCmd = Get-Command tar.exe -ErrorAction SilentlyContinue
if ($tarCmd) {
    & $tarCmd.Source -xzf $Tarball -C $extract --strip-components=1
    if ($LASTEXITCODE -ne 0) { throw 'tar extraction failed' }
} else {
    $7z = Get-ChildItem 'C:\Tools\7zip','C:\home\usr\bin' -Recurse -Filter 7z.exe -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
    if (-not $7z) { throw 'neither tar.exe nor 7z.exe found' }
    $stage = "$extract.stage"
    New-Item -ItemType Directory -Force $stage | Out-Null
    & $7z x -y $Tarball "-o$stage" | Out-Null
    $tarIn = Get-ChildItem $stage -Filter '*.tar' | Select-Object -First 1 -ExpandProperty FullName
    & $7z x -y $tarIn "-o$extract" | Out-Null
    $top = Get-ChildItem $extract -Directory | Select-Object -First 1
    if (-not $top) { throw 'archive layout unexpected' }
    Move-Item $top.FullName $source
    Remove-Item -Recurse -Force $stage, $extract
}
if (Test-Path $extract) { Move-Item $extract $source }

$gitCmd = Get-Command git.exe -ErrorAction SilentlyContinue
Push-Location $source
try {
    if ($gitCmd) {
        # Prevent git from finding a parent repository and silently skipping
        # patch paths outside the extracted OpenSSL tree.
        $env:GIT_CEILING_DIRECTORIES = Split-Path $source -Parent
        # Normalize CRLF checkout of the patch file to LF for the pristine tree.
        $normalized = Join-Path $env:TEMP 'openaic-aic-lf.patch'
        $patchText = ([System.IO.File]::ReadAllText($PatchFile)) -replace "`r`n", "`n"
        [System.IO.File]::WriteAllText($normalized, $patchText,
            (New-Object System.Text.UTF8Encoding($false)))
        & $gitCmd.Source apply --whitespace=nowarn $normalized
        $applyRc = $LASTEXITCODE
        Remove-Item $normalized -Force -ErrorAction SilentlyContinue
        if ($applyRc -ne 0) { throw 'git apply failed' }
        if (-not (Test-Path (Join-Path $source 'include\openssl\aic.h'))) {
            throw 'AIC patch did not apply to the OpenSSL source tree'
        }
    } else {
        throw 'git.exe is required to apply the AIC patch'
    }
    $logDir = Join-Path $root 'build\win-msvc'
    New-Item -ItemType Directory -Force $logDir | Out-Null
    $mode = if ($Shared) { 'shared' } else { 'no-shared' }
    & $perl Configure VC-WIN64A $mode no-asm enable-unit-test *> (Join-Path $logDir 'openssl-configure.log')
    if ($LASTEXITCODE -ne 0) {
        Get-Content (Join-Path $logDir 'openssl-configure.log') -Tail 40
        throw "OpenSSL Configure failed ($LASTEXITCODE)"
    }
    & nmake /nologo build_libs *> (Join-Path $logDir 'openssl-build.log')
    if ($LASTEXITCODE -ne 0) {
        Get-Content (Join-Path $logDir 'openssl-build.log') -Tail 60
        throw "nmake build_libs failed ($LASTEXITCODE)"
    }
    Get-ChildItem *.lib,*.dll | Select-Object Name,Length
} finally {
    Pop-Location
}
Write-Host "OPENSSL_MSVC_BUILD_OK $source"
