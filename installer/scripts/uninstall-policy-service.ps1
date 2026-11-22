param(
    [Parameter(Mandatory = $true)][string]$AppDir
)

$ErrorActionPreference = 'Continue'
$serviceName = 'C2H6OAgent'
$logDir = 'C:\C2H6O\data'
$logPath = Join-Path $logDir 'install-service.log'

function Write-Log([string]$Message) {
    try {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Add-Content -Path $logPath -Value ("{0:yyyy-MM-dd HH:mm:ss.fff} {1}" -f (Get-Date), $Message)
    } catch { }
}

Write-Log "=== C2H6O policy service uninstall ==="

Get-Process -Name 'C2H6O.UI' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# Remove the old scheduled-task form as well, so upgrades/uninstalls never
# leave two policy engines fighting over the global mutex.
Stop-ScheduledTask -TaskName 'C2H6O Policy' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'C2H6O Policy' -Confirm:$false -ErrorAction SilentlyContinue

& sc.exe stop $serviceName 2>&1 | Out-Null
Start-Sleep -Seconds 3
& sc.exe delete $serviceName 2>&1 | Out-Null
Start-Sleep -Seconds 2

try {
    Get-CimInstance Win32_Process -Filter "Name = 'C2H6O.Service.exe'" |
        Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($AppDir, [StringComparison]::OrdinalIgnoreCase) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
} catch { }

Write-Log 'policy service removed'
Write-Host 'policy service removed'
