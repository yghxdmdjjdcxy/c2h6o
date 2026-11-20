# driver/load-test.ps1
# TEST VM ONLY. Installs the already-signed C2H6O.sys, loads the minifilter,
# starts the user-mode consumer, creates/renames/deletes a small probe file, and
# prints the captured events.
#
# Run from an elevated PowerShell on the isolated VM. The VM must have test
# signing enabled and the certificate from sign-test.ps1 installed.

param(
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build\x64\Release'),
    [string]$ConsumerPath = (Join-Path $PSScriptRoot 'tools\build\x64\Release\C2H6O_Consumer.exe'),
    [string]$ProbeDir = 'C:\C2H6O\probe'
)

$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}
if (-not (Test-Path (Join-Path $BuildDir 'C2H6O.sys'))) { throw 'C2H6O.sys missing; build first' }
if (-not (Test-Path $ConsumerPath)) { throw 'C2H6O_Consumer.exe missing; build first' }

$driverDst = Join-Path $env:SystemRoot 'System32\drivers\C2H6O.sys'
Copy-Item (Join-Path $BuildDir 'C2H6O.sys') $driverDst -Force

& sc.exe stop C2H6O 2>$null | Out-Null
& sc.exe delete C2H6O 2>$null | Out-Null
& sc.exe create C2H6O type= filesystem start= demand error= normal `
    binPath= $driverDst group= 'FSFilter Anti-Virus' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc create failed' }

$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\C2H6O'
New-Item -Path "$svc\Instances" -Force | Out-Null
Set-ItemProperty -Path "$svc\Instances" -Name DefaultInstance -Value 'C2H6O Instance' -Type String
New-Item -Path "$svc\Instances\C2H6O Instance" -Force | Out-Null
Set-ItemProperty -Path "$svc\Instances\C2H6O Instance" -Name Altitude -Value '321000' -Type String

& fltmc.exe load C2H6O
if ($LASTEXITCODE -ne 0) { throw 'fltmc load failed' }
& fltmc.exe filters | Select-String C2H6O
& fltmc.exe instances | Select-String C2H6O

$log = Join-Path 'C:\C2H6O' 'events.log'
New-Item -ItemType Directory -Path 'C:\C2H6O' -Force | Out-Null
$consumer = Start-Process -FilePath $ConsumerPath -NoNewWindow -PassThru `
    -RedirectStandardOutput $log -RedirectStandardError (Join-Path 'C:\C2H6O' 'consumer.err')
Start-Sleep -Seconds 2

New-Item -ItemType Directory -Path $ProbeDir -Force | Out-Null
Set-Content -Path (Join-Path $ProbeDir 'a.txt') -Value 'c2h6o-probe' -Encoding Ascii
Get-Content -Path (Join-Path $ProbeDir 'a.txt') | Out-Null
Rename-Item -Path (Join-Path $ProbeDir 'a.txt') -NewName 'b.txt'
Remove-Item -Path (Join-Path $ProbeDir 'b.txt') -Force
Start-Sleep -Seconds 2

Stop-Process -Id $consumer.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
& fltmc.exe unload C2H6O
& sc.exe delete C2H6O | Out-Null

Write-Host '--- events ---'
Get-Content $log -ErrorAction SilentlyContinue
