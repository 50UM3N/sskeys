# Run once, or pass "install" to keep the verified binary.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$machine = $env:PROCESSOR_ARCHITEW6432
if (!$machine) { $machine = $env:PROCESSOR_ARCHITECTURE }
$arch = switch ($machine) {
    'AMD64' { 'amd64' }
    'ARM64' { 'arm64' }
    default { throw 'sskeys supports x86-64 and ARM64 on Windows.' }
}

$base = 'https://github.com/50UM3N/sskeys/releases'
$tag = $env:SSKEYS_VERSION
if (!$tag -or $tag -ceq 'latest') {
    $base = "$base/latest/download"
} elseif ($tag -cmatch '\Av[0-9]+\.[0-9]+\.[0-9]+\z') {
    $base = "$base/download/$tag"
} else {
    throw 'SSKEYS_VERSION must be latest or a tag like v1.0.0.'
}

$asset = "sskeys-windows-$arch.exe"
$dir = Join-Path ([IO.Path]::GetTempPath()) "sskeys-$([guid]::NewGuid())"
$binary = Join-Path $dir $asset
$manifest = Join-Path $dir 'checksums.txt'
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt" -OutFile $manifest -TimeoutSec 120
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $binary -TimeoutSec 120
    $hash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
    $entries = @(Get-Content -LiteralPath $manifest | Where-Object { $_.EndsWith("  $asset") })
    if ($entries.Count -ne 1 -or $entries[0] -ne "$hash  $asset") {
        throw 'SHA-256 check failed. Refusing to run the download.'
    }
    & $binary @args
    $status = $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $binary, $manifest -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $dir -ErrorAction SilentlyContinue
}

# A remotely invoked script block should leave its PowerShell session open.
if ($PSCommandPath -and $MyInvocation.InvocationName -ne '.') { exit $status }
