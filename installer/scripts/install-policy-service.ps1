param(
    [Parameter(Mandatory = $true)][string]$AppDir,
    # 用户态模式下服务可以先注册不启动：驱动缺失时允许失败，把原因写进日志而不是中断安装。
    [switch]$AllowStartFailure
)

$ErrorActionPreference = 'Stop'
$serviceName = 'C2H6OAgent'
$displayName = 'C2H6O Policy Service'
$serviceExe = Join-Path $AppDir 'service\C2H6O.Service.exe'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\C2H6OAgent'
$logDir = 'C:\C2H6O\data'
$logPath = Join-Path $logDir 'install-service.log'

function Write-Log([string]$Message) {
    try {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Add-Content -Path $logPath -Value ("{0:yyyy-MM-dd HH:mm:ss.fff} {1}" -f (Get-Date), $Message)
    } catch { }
}

function Remove-StaleServiceKey {
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Test-Path -LiteralPath $serviceKey)) { return $true }
        try {
            Remove-Item -LiteralPath $serviceKey -Recurse -Force -ErrorAction Stop
            Write-Log "stale service key removed"
            return $true
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    return $false
}

Write-Log "=== C2H6O policy service install ==="
Write-Log "service exe: $serviceExe"
if (-not (Test-Path -LiteralPath $serviceExe)) {
    Write-Log "missing policy service: $serviceExe"
    throw "missing policy service: $serviceExe"
}

# Migrate from the old scheduled-task installation. The task ran as the
# interactive administrator because Sandboxie needs a desktop; the SCM service
# now runs as SYSTEM and launches sandbox commands with the active user token.
try {
    Stop-ScheduledTask -TaskName 'C2H6O Policy' -ErrorAction SilentlyContinue
} catch { }
try {
    Unregister-ScheduledTask -TaskName 'C2H6O Policy' -Confirm:$false -ErrorAction SilentlyContinue
} catch { }

# Stop and remove a previous agent service. SCM can keep a deleted service
# object in "marked for deletion" for a few seconds; if the registry key survives,
# New-Service will fail. Remove both, with a retry, before creating it again.
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    $stopOutput = & sc.exe stop $serviceName 2>&1 | Out-String
    Write-Log ("sc stop: " + $stopOutput.Trim())
    for ($i = 0; $i -lt 20; $i++) {
        $query = & sc.exe query $serviceName 2>&1 | Out-String
        if ($query -match 'STOPPED' -or $query -match '1060') { break }
        Start-Sleep -Milliseconds 500
    }
    $deleteOutput = & sc.exe delete $serviceName 2>&1 | Out-String
    Write-Log ("sc delete: " + $deleteOutput.Trim())
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 500
    }
}

if (-not (Remove-StaleServiceKey)) {
    throw "service key is still in use; reboot is required before C2H6OAgent can be recreated: $serviceKey"
}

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
$created = $null
$lastError = ''
for ($attempt = 1; $attempt -le 3; $attempt++) {
    try {
        New-Service -Name $serviceName -BinaryPathName $binPath -StartupType Automatic -DisplayName $displayName -ErrorAction Stop | Out-Null
        $created = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($null -ne $created) {
            Write-Log "service created via New-Service (attempt $attempt)"
            break
        }
        $lastError = "New-Service returned but the service is not visible"
        Write-Log $lastError
    } catch {
        $lastError = $_.Exception.Message
        Write-Log ("New-Service failed (attempt $attempt): " + $lastError)
        $visible = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($null -ne $visible) {
            $created = $visible
            Write-Log "service already visible after New-Service error (attempt $attempt)"
            break
        }
        Remove-StaleServiceKey | Out-Null
    }
    Start-Sleep -Seconds 1
}

if ($null -eq $created) {
    throw "service $serviceName was not created: $lastError"
}

$qc = & sc.exe qc $serviceName 2>&1 | Out-String
Write-Log ("sc qc: " + $qc.Trim())
if ($qc -notmatch [Regex]::Escape($serviceExe)) {
    throw "service binPath does not contain $serviceExe"
}

& sc.exe description $serviceName 'C2H6O real-time protection policy engine; starts with Windows.' 2>&1 | Out-Null
& sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 2>&1 | Out-Null
$startOutput = & sc.exe start $serviceName 2>&1 | Out-String
Write-Log ("sc start: " + $startOutput.Trim())

$running = $false
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    $query = & sc.exe query $serviceName 2>&1 | Out-String
    if ($query -match 'RUNNING') { $running = $true; break }
}

if (-not $running) {
    $tail = ''
    try {
        if (Test-Path (Join-Path $logDir 'service.log')) {
            $tail = (Get-Content (Join-Path $logDir 'service.log') -Tail 40 | Out-String)
        }
    } catch { }
    Write-Log "service failed to start; query="
    Write-Log $query
    Write-Log "service.log tail:"
    Write-Log $tail
    if ($AllowStartFailure) {
        Write-Log "policy service registered but not RUNNING (allowed by -AllowStartFailure)"
        Write-Host "policy service registered but not running: $serviceName"
        exit 0
    }
    throw "policy service did not reach RUNNING. See $logPath and C:\C2H6O\data\service.log"
}

Write-Log "policy service RUNNING: $serviceName"
Write-Host "policy service registered and running: $serviceName"

function Test-ControlPipe {
    # 装完自检一次：服务进程在不在 RUNNING 是一回事，控制管道能不能通是另一回事。
    # 旧版只看服务状态，管道锁死了也当装好了，用户打开控制台就是"联系不上策略服务"。
    try {
        $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'C2H6OControl', [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
        $pipe.Connect(2000)
        $writer = [System.IO.StreamWriter]::new($pipe, [System.Text.Encoding]::UTF8)
        $writer.AutoFlush = $true
        $writer.WriteLine('{"cmd":"ping"}')
        $reader = [System.IO.StreamReader]::new($pipe, [System.Text.Encoding]::UTF8)
        $line = $reader.ReadLine()
        $writer.Dispose(); $reader.Dispose(); $pipe.Dispose()
        if ($line -match 'pong') { Write-Log "control pipe ping ok"; return $true }
        Write-Log ("control pipe answered: " + $line)
        return $false
    } catch {
        Write-Log ("control pipe ping failed: " + $_.Exception.Message)
        return $false
    }
}

for ($i = 0; $i -lt 5; $i++) {
    if (Test-ControlPipe) { break }
    Start-Sleep -Milliseconds 800
}
