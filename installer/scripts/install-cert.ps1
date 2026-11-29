param(
    [Parameter(Mandatory = $true)][string]$CerPath
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $CerPath)) { throw "missing certificate: $CerPath" }
& certutil.exe -addstore -f Root $CerPath 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { throw "certutil failed to add the root certificate: $LASTEXITCODE" }
& certutil.exe -addstore -f TrustedPublisher $CerPath 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { throw "certutil failed to add the trusted publisher certificate: $LASTEXITCODE" }
Write-Host "test certificate installed: $CerPath"
