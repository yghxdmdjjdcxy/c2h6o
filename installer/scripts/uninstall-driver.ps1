param(
    [Parameter(Mandatory = $true)][string]$AppDir
)

$ErrorActionPreference = 'Stop'
$logDir = 'C:\C2H6O'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
Start-Transcript -Path (Join-Path $logDir 'uninstall-driver.log') -Force | Out-Null

try {
    Write-Host '=== C2H6O driver uninstall ==='
    $dst = 'C:\Windows\System32\drivers\C2H6O.sys'
    $filters = (& fltmc.exe filters 2>&1 | Out-String)
    if ($filters -match '(?im)^\s*C2H6O\s') {
        & fltmc.exe unload C2H6O 2>&1 | Out-Host
        Start-Sleep -Seconds 4
    }

    $filters = (& fltmc.exe filters 2>&1 | Out-String)
    if ($filters -match '(?im)^\s*C2H6O\s') {
        throw 'C2H6O is still loaded; reboot and run uninstall again (do not delete the service key while loaded).'
    }

    & sc.exe stop C2H6O 2>&1 | Out-Host
    Start-Sleep -Seconds 1
    & sc.exe delete C2H6O 2>&1 | Out-Host
    Start-Sleep -Seconds 1
    if (Test-Path $dst) { Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue }

    # raw disk gate
    & sc.exe stop C2H6ODiskGuard 2>&1 | Out-Host
    Start-Sleep -Seconds 3
    & sc.exe delete C2H6ODiskGuard 2>&1 | Out-Host
    $dgDst = 'C:\Windows\System32\drivers\C2H6ODiskGuard.sys'
    if (Test-Path $dgDst) { Remove-Item -LiteralPath $dgDst -Force -ErrorAction SilentlyContinue }
    Write-Host '=== C2H6ODiskGuard uninstall done ==='

    Write-Host '=== C2H6O driver uninstall OK ==='
}
finally {
    Stop-Transcript | Out-Null
}
