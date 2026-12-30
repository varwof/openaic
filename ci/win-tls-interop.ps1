# SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
# SPDX-License-Identifier: Apache-2.0
#
# Run live TLS 1.3 interop tests between the MSVC-built C peer and
# Go/Java/.NET peers on Windows.
param(
    [string]$Root = '',
    [Parameter(Mandatory = $true)][string]$TlsInteropExe
)
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$work = Join-Path $Root 'build\win-tls'
New-Item -ItemType Directory -Force $work | Out-Null
$V = Join-Path $Root 'test\vectors\out'
$cert = Join-Path $V 'aic-good.pem'
$key = Join-Path $V 'aic-good-key.pem'
$principal = Join-Path $V 'user-principal.pem'

function Show-Log([string]$path) {
    if (Test-Path $path) {
        Write-Host "--- $path ---"
        Get-Content $path -Tail 60
    }
}

function Start-Peer([string]$exe, [string[]]$argList, [string]$log, [string]$err) {
    if (Test-Path $log) { Remove-Item $log -Force }
    if (Test-Path $err) { Remove-Item $err -Force }
    $p = Start-Process -FilePath $exe -ArgumentList $argList `
        -RedirectStandardOutput $log -RedirectStandardError $err `
        -NoNewWindow -PassThru
    return $p
}

function Wait-Port([string]$log) {
    for ($i = 0; $i -lt 100; $i++) {
        if (Test-Path $log) {
            $line = Get-Content $log -ErrorAction SilentlyContinue |
                Where-Object { $_ -match '^PORT (\d+)$' } |
                Select-Object -First 1
            if ($line -and $line -match '^PORT (\d+)$') { return $Matches[1] }
        }
        Start-Sleep -Milliseconds 100
    }
    throw "no PORT line in $log"
}

function Invoke-Fg([string]$exe, [string[]]$argList, [string]$log) {
    if (Test-Path $log) { Remove-Item $log -Force }
    $err = "$log.err"
    if (Test-Path $err) { Remove-Item $err -Force }
    $p = Start-Process -FilePath $exe -ArgumentList $argList `
        -RedirectStandardOutput $log -RedirectStandardError $err `
        -NoNewWindow -PassThru
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) {
        Show-Log $log
        Show-Log $err
        throw "$exe exited with $($p.ExitCode)"
    }
}

function Wait-PeerExit($p, [string]$name, [string]$log, [string]$err) {
    if (-not $p.WaitForExit(15000)) {
        try { $p.Kill() } catch { }
        Show-Log $log
        Show-Log $err
        throw "$name did not exit"
    }
    if ($p.ExitCode -ne 0) {
        Show-Log $log
        Show-Log $err
        throw "$name exited with $($p.ExitCode)"
    }
}

function Stop-Peer($p) {
    if ($p -and -not $p.HasExited) {
        try { $p.Kill() } catch { }
    }
}

function Check-Content([string]$path, [string]$pattern, [string]$label) {
    if (-not (Test-Path $path)) { throw "missing log $path" }
    $text = Get-Content $path -Raw
    if ($text -notmatch ("(?m)" + $pattern)) {
        Show-Log $path
        throw "$label missing $pattern"
    }
}

# Build peers.
Push-Location (Join-Path $Root 'test\tls_interop')
try {
    & go build -o (Join-Path $work 'tls_interop_go.exe') .
    if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
} finally { Pop-Location }
$javaDir = Join-Path $work 'java'
New-Item -ItemType Directory -Force $javaDir | Out-Null
& javac -d $javaDir (Join-Path $Root 'test\tls_interop_java\TlsInterop.java')
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
$dotnetDir = Join-Path $work 'dotnet_interop'
& dotnet build (Join-Path $Root 'test\tls_interop_dotnet\TlsInterop.csproj') `
    -c Release -o $dotnetDir --nologo *> (Join-Path $work 'dotnet-build.log')
if ($LASTEXITCODE -ne 0) {
    Show-Log (Join-Path $work 'dotnet-build.log')
    throw 'dotnet build failed'
}
$goExe = Join-Path $work 'tls_interop_go.exe'
$dotnetDll = Join-Path $dotnetDir 'tls_interop_dotnet.dll'

# --- Go ---
Write-Host '==> C client -> Go server'
$log = Join-Path $work 'go-server.log'; $err = "$log.err"
$p = Start-Peer $goExe @('-mode', 'server', '-cert', $cert, '-key', $key) $log $err
try {
    $port = Wait-Port $log
    Invoke-Fg $TlsInteropExe @('client', $port, $cert, $principal) (Join-Path $work 'c-client-go.log')
    Wait-PeerExit $p 'Go server' $log $err
    Check-Content $log '^GO_SERVER_OK ' 'Go server'
    Check-Content (Join-Path $work 'c-client-go.log') '^C_CLIENT_OK verify=0 ' 'C client'
} finally { Stop-Peer $p }

Write-Host '==> Go client -> C server'
$log = Join-Path $work 'go-cserver.log'; $err = "$log.err"
$p = Start-Peer $TlsInteropExe @('server', $cert, $key, $cert, $principal) $log $err
try {
    $port = Wait-Port $log
    Invoke-Fg $goExe @('-mode', 'client', '-addr', "127.0.0.1:$port",
        '-cert', $cert, '-key', $key, '-ca', $cert) (Join-Path $work 'go-client.log')
    Wait-PeerExit $p 'C server' $log $err
    Check-Content $log '^C_SERVER_OK verify=0 ' 'C server'
    Check-Content (Join-Path $work 'go-client.log') '^GO_CLIENT_OK ' 'Go client'
} finally { Stop-Peer $p }

# --- Java ---
Write-Host '==> C client -> Java server'
$log = Join-Path $work 'java-server.log'; $err = "$log.err"
$p = Start-Peer 'java' @('-Djava.net.preferIPv4Stack=true', '-cp', $javaDir,
    'TlsInterop', 'server', $cert, $key) $log $err
try {
    $port = Wait-Port $log
    Invoke-Fg $TlsInteropExe @('client', $port, $cert, $principal) (Join-Path $work 'c-client-java.log')
    Wait-PeerExit $p 'Java server' $log $err
    Check-Content $log '^JAVA_SERVER_OK ' 'Java server'
    Check-Content (Join-Path $work 'c-client-java.log') '^C_CLIENT_OK verify=0 ' 'C client'
} finally { Stop-Peer $p }

Write-Host '==> Java client -> C server'
$log = Join-Path $work 'java-cserver.log'; $err = "$log.err"
$p = Start-Peer $TlsInteropExe @('server', $cert, $key, $cert, $principal) $log $err
try {
    $port = Wait-Port $log
    Invoke-Fg 'java' @('-Djava.net.preferIPv4Stack=true', '-cp', $javaDir,
        'TlsInterop', 'client', 'localhost', $port, $cert, $key, $cert) (Join-Path $work 'java-client.log')
    Wait-PeerExit $p 'C server' $log $err
    Check-Content $log '^C_SERVER_OK verify=0 ' 'C server'
    Check-Content (Join-Path $work 'java-client.log') '^JAVA_CLIENT_OK ' 'Java client'
} finally { Stop-Peer $p }

# --- .NET ---
Write-Host '==> C client -> .NET server'
$log = Join-Path $work 'dotnet-server.log'; $err = "$log.err"
$p = Start-Peer 'dotnet' @($dotnetDll, 'server', $cert, $key) $log $err
try {
    $port = Wait-Port $log
    Invoke-Fg $TlsInteropExe @('client', $port, $cert, $principal) (Join-Path $work 'c-client-dotnet.log')
    Wait-PeerExit $p '.NET server' $log $err
    Check-Content $log '^DOTNET_SERVER_OK ' '.NET server'
    Check-Content (Join-Path $work 'c-client-dotnet.log') '^C_CLIENT_OK verify=0 ' 'C client'
} finally { Stop-Peer $p }

Write-Host '==> .NET client -> C server'
$log = Join-Path $work 'dotnet-cserver.log'; $err = "$log.err"
$p = Start-Peer $TlsInteropExe @('server', $cert, $key, $cert, $principal) $log $err
try {
    $port = Wait-Port $log
    Invoke-Fg 'dotnet' @($dotnetDll, 'client', 'localhost', $port, $cert, $key, $cert) `
        (Join-Path $work 'dotnet-client.log')
    Wait-PeerExit $p 'C server' $log $err
    Check-Content $log '^C_SERVER_OK verify=0 ' 'C server'
    Check-Content (Join-Path $work 'dotnet-client.log') '^DOTNET_CLIENT_OK ' '.NET client'
} finally { Stop-Peer $p }

Write-Host 'WINDOWS_TLS_INTEROP_OK'
