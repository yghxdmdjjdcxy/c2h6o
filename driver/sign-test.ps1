# driver/sign-test.ps1
# TEST VM ONLY. Creates a local self-signed code-signing certificate, installs
# the public certificate into Root/TrustedPublisher, and signs C2H6O.sys.
#
# Do not run on a shared or production machine. Test signing must already be
# enabled on the isolated VM (bcdedit /enum {current} shows testsigning Yes).

param(
    [string]$SysPath = (Join-Path $PSScriptRoot 'build\x64\Release\C2H6O.sys'),
    [string]$Subject = 'CN=C2H6O Test'
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $SysPath)) { throw "missing driver: $SysPath" }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

$cert = Get-ChildItem Cert:\LocalMachine\My |
    Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey } |
    Select-Object -First 1

if (-not $cert) {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -CertStoreLocation Cert:\LocalMachine\My `
        -KeyExportPolicy Exportable `
        -KeyUsage DigitalSignature `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3')
}

$cerPath = Join-Path $PSScriptRoot 'C2H6O-test.cer'
Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null

$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe |
    Where-Object { $_.FullName -match '\x64\' } |
    Select-Object -First 1
if (-not $signtool) { throw 'signtool.exe not found in Windows Kits' }

& $signtool.FullName sign /fd sha256 /sha1 $cert.Thumbprint $SysPath
if ($LASTEXITCODE -ne 0) { throw "signtool failed: $LASTEXITCODE" }

& $signtool.FullName verify /v /pa $SysPath
Write-Host "signed: $SysPath"
Write-Host "cert:   $cerPath"
