# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
#
# Resolve an MSVC x64 toolchain (VS2013 or VS2022+) and Windows SDK environment.

function Initialize-MsvcEnvironment {
    param(
        [string]$VC = '',
        [string]$WindowsKits = ''
    )
    $ErrorActionPreference = 'Stop'

    if (-not $VC) {
        $toolsets = @()
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path $vswhere) {
            $installPaths = @(& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
            foreach ($p in $installPaths) {
                if (-not $p) { continue }
                $msvcRoot = Join-Path $p.Trim() 'VC\Tools\MSVC'
                if (Test-Path $msvcRoot) {
                    $toolsets += Get-ChildItem $msvcRoot -Directory -ErrorAction SilentlyContinue
                }
            }
        }
        foreach ($pattern in @(
            'C:\Program Files\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*',
            'C:\Program Files (x86)\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*'
        )) {
            $toolsets += Get-Item $pattern -ErrorAction SilentlyContinue
        }
        $toolset = $toolsets | Sort-Object Name -Descending | Select-Object -First 1
        if ($toolset) {
            $VC = $toolset.FullName
        } elseif (Test-Path 'C:\Tools\VS2013\include') {
            $VC = 'C:\Tools\VS2013'
        } elseif (Test-Path 'C:\home\env\VS2013\include') {
            $VC = 'C:\home\env\VS2013'
        } elseif (Test-Path 'C:\Program Files (x86)\Microsoft Visual Studio 12.0\VC\include') {
            $VC = 'C:\Program Files (x86)\Microsoft Visual Studio 12.0\VC'
        }
    }
    if (-not $VC -or -not (Test-Path $VC)) {
        throw 'No MSVC toolset found (set -VC <VC dir>)'
    }

    $bin = $null
    foreach ($candidate in @(
        (Join-Path $VC 'bin\Hostx64\x64'),
        (Join-Path $VC 'bin\amd64'),
        (Join-Path $VC 'bin\Hostx86\x64'),
        (Join-Path $VC 'bin')
    )) {
        if (Test-Path (Join-Path $candidate 'cl.exe')) { $bin = $candidate; break }
    }
    if (-not $bin) { throw "cl.exe not found under $VC" }

    $includes = @((Join-Path $VC 'include'))
    $libs = @()
    foreach ($candidate in @(
        (Join-Path $VC 'lib\x64'),
        (Join-Path $VC 'lib\amd64')
    )) {
        if (Test-Path $candidate) { $libs += $candidate }
    }

    if (-not $WindowsKits) {
        foreach ($candidate in @(
            (Join-Path $VC 'WindowsKits\8.1'),
            'C:\Program Files (x86)\Windows Kits\8.1',
            'C:\Program Files (x86)\Windows Kits\10',
            'C:\Program Files\Windows Kits\10'
        )) {
            if (Test-Path (Join-Path $candidate 'Include')) { $WindowsKits = $candidate; break }
        }
    }
    if (-not $WindowsKits -or -not (Test-Path (Join-Path $WindowsKits 'Include'))) {
        throw 'No Windows SDK found (set -WindowsKits <sdk dir>)'
    }

    $sdkInc = @()
    $sdkLibs = @()
    $sdkVersion = $null
    if (Test-Path (Join-Path $WindowsKits 'Include\um')) {
        foreach ($candidate in @(
            (Join-Path $WindowsKits 'Include\um'),
            (Join-Path $WindowsKits 'Include\shared'),
            (Join-Path $WindowsKits 'Include\winrt'),
            (Join-Path $WindowsKits 'Include\ucrt')
        )) {
            if (Test-Path $candidate) { $sdkInc += $candidate }
        }
        foreach ($candidate in @(
            (Join-Path $WindowsKits 'Lib\winv6.3\um\x64'),
            (Join-Path $WindowsKits 'Lib\winv6.3\ucrt\x64'),
            (Join-Path $WindowsKits 'Lib\um\x64'),
            (Join-Path $WindowsKits 'Lib\ucrt\x64')
        )) {
            if (Test-Path $candidate) { $sdkLibs += $candidate }
        }
    } else {
        $ver = Get-ChildItem (Join-Path $WindowsKits 'Include') -Directory -ErrorAction SilentlyContinue |
            Where-Object { Test-Path (Join-Path $_.FullName 'um\windows.h') } |
            Sort-Object Name -Descending | Select-Object -First 1
        if (-not $ver) { throw "No usable SDK version under $WindowsKits\Include" }
        $sdkVersion = $ver.Name
        $incBase = Join-Path $WindowsKits ("Include\$($ver.Name)")
        foreach ($sub in @('um', 'shared', 'winrt', 'ucrt')) {
            $p = Join-Path $incBase $sub
            if (Test-Path $p) { $sdkInc += $p }
        }
        foreach ($sub in @("Lib\$($ver.Name)\um\x64", "Lib\$($ver.Name)\ucrt\x64")) {
            $p = Join-Path $WindowsKits $sub
            if (Test-Path $p) { $sdkLibs += $p }
        }
    }
    if ($sdkInc.Count -eq 0 -or $libs.Count -eq 0) {
        throw "Incomplete MSVC/SDK environment (VC=$VC, SDK=$WindowsKits)"
    }

    $sdkBins = @()
    foreach ($candidate in @(
        (Join-Path $WindowsKits 'bin\x64'),
        (Join-Path $WindowsKits 'bin')
    )) {
        if (Test-Path (Join-Path $candidate 'rc.exe')) { $sdkBins += $candidate }
    }
    if ($sdkVersion) {
        $versionBin = Join-Path $WindowsKits "bin\$sdkVersion\x64"
        if (Test-Path (Join-Path $versionBin 'rc.exe')) { $sdkBins = @($versionBin) + $sdkBins }
    }
    $env:INCLUDE = (@($includes) + $sdkInc) -join ';'
    $env:LIB = (@($libs) + $sdkLibs) -join ';'
    $env:PATH = (@($bin) + @((Join-Path $VC 'bin')) + $sdkBins + @($env:PATH)) -join ';'
    $env:VSLANG = '1033'
    $legacy = Test-Path (Join-Path $VC 'crt\src\intel')
    return @{ VCDir = $VC; BinDir = $bin; WindowsKits = $WindowsKits; IsLegacy = $legacy }
}

function Resolve-NativePerl {
    $candidates = @()
    $cmd = Get-Command perl.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }
    $candidates += @(
        'C:\Strawberry\perl\bin\perl.exe',
        'C:\Tools\msys64\mingw64\bin\perl.exe'
    )
    if (Test-Path 'C:\hostedtoolcache\windows\Perl') {
        $candidates += Get-ChildItem 'C:\hostedtoolcache\windows\Perl' -Recurse -Filter perl.exe -ErrorAction SilentlyContinue |
            ForEach-Object { $_.FullName }
    }
    foreach ($p in $candidates) {
        if (-not $p -or -not (Test-Path $p)) { continue }
        try {
            $os = (& $p -e 'print $^O' 2>$null | Out-String).Trim()
            if ($os -eq 'MSWin32') { return $p }
        } catch { }
    }
    return $null
}
