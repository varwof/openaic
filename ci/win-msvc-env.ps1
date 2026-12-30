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
        foreach ($base in @(
            'C:\Program Files\Microsoft Visual Studio\2022',
            'C:\Program Files (x86)\Microsoft Visual Studio\2022'
        )) {
            if (Test-Path $base) {
                foreach ($edition in (Get-ChildItem $base -Directory -ErrorAction SilentlyContinue)) {
                    $msvcRoot = Join-Path $edition.FullName 'VC\Tools\MSVC'
                    if (Test-Path $msvcRoot) {
                        $toolsets += Get-ChildItem $msvcRoot -Directory -ErrorAction SilentlyContinue
                    }
                }
            }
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

    $env:INCLUDE = (@($includes) + $sdkInc) -join ';'
    $env:LIB = (@($libs) + $sdkLibs) -join ';'
    $env:PATH = "$bin;$(Join-Path $VC 'bin');$env:PATH"
    $env:VSLANG = '1033'
    return @{ VCDir = $VC; BinDir = $bin; WindowsKits = $WindowsKits }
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
