param(
    [Parameter(Mandatory = $true)][string]$CerPath
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $CerPath)) { throw "missing certificate: $CerPath" }
& certutil.exe -addstore -f Root $CerPath 2>&1 | Out-Host
& certutil.exe -addstore -f TrustedPublisher $CerPath 2>&1 | Out-Host
Write-Host "test certificate installed: $CerPath"
