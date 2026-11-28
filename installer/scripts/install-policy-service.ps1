param(
    [Parameter(Mandatory = $true)][string]$AppDir
)

$ErrorActionPreference = 'Stop'
$serviceName = 'C2H6OAgent'
$displayName = 'C2H6O Policy Service'
$serviceExe = Join-Path $AppDir 'service\C2H6O.Service.exe'
$logDir = 'C:\C2H6O\data'
$logPath = Join-Path $logDir 'install-service.log'

function Write-Log([string]$Message) {
    try {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Add-Content -Path $logPath -Value ("{0:yyyy-MM-dd HH:mm:ss.fff} {1}" -f (Get-Date), $Message)
    } catch { }
}

if (-not (Test-Path $serviceExe)) { throw "missing policy service: $serviceExe" }

Write-Log "=== C2H6O policy service install ==="
Write-Log "service exe: $serviceExe"

# Migrate from the old scheduled-task installation. The task ran as the
# interactive administrator because Sandboxie needs a desktop; the SCM service
# now runs as SYSTEM and launches sandbox commands with the active user token.
try {
    Stop-ScheduledTask -TaskName 'C2H6O Policy' -ErrorAction SilentlyContinue
} catch { }
try {
    Unregister-ScheduledTask -TaskName 'C2H6O Policy' -Confirm:$false -ErrorAction SilentlyContinue
} catch { }

# Stop a previous agent service if an upgrade left it behind.
& sc.exe stop $serviceName 2>&1 | Out-Null
Start-Sleep -Seconds 2
& sc.exe delete $serviceName 2>&1 | Out-Null
Start-Sleep -Seconds 2

# Stop a stale process from the old scheduled task before replacing the exe.
try {
    Get-CimInstance Win32_Process -Filter "Name = 'C2H6O.Service.exe'" |
        Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($AppDir, [StringComparison]::OrdinalIgnoreCase) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
} catch { }

$binPath = '"' + $serviceExe + '" --service'
Write-Log "creating service $serviceName"
# sc.exe re-parses its command line, so a PowerShell-quoted binPath loses the
# quotes around the exe path. New-Service writes BinaryPathName verbatim.
try {
    New-Service -Name $serviceName -BinaryPathName $binPath -StartupType Automatic -DisplayName $displayName | Out-Null
    Write-Log "service created via New-Service"
} catch {
    Write-Log ("New-Service failed: " + $_.Exception.Message)
}
$created = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if (-not $created) { throw "service $serviceName was not created" }

& sc.exe description $serviceName 'C2H6O real-time protection policy engine; starts with Windows.' 2>&1 | Out-Null
& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 2>&1 | Out-Null
& sc.exe start $serviceName 2>&1 | Out-Null

$running = $false
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 500
    $query = & sc.exe query $serviceName 2>&1
    if ($query -match 'RUNNING') { $running = $true; break }
}

if (-not $running) {
    $tail = ''
    try {
        if (Test-Path (Join-Path $logDir 'service.log')) {
            $tail = (Get-Content (Join-Path $logDir 'service.log') -Tail 20 | Out-String)
        }
    } catch { }
    Write-Log "service failed to start; log tail: $tail"
    throw "policy service did not reach RUNNING. See $logPath and C:\C2H6O\data\service.log"
}

Write-Log "policy service RUNNING: $serviceName"
Write-Host "policy service registered and running: $serviceName"
