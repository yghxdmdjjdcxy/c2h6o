param(
    [Parameter(Mandatory = $true)][string]$AppDir
)

$ErrorActionPreference = 'Stop'
$logDir = 'C:\C2H6O'
$rebootMarker = 'C:\C2H6O\data\reboot-required.txt'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
New-Item -ItemType Directory -Path (Split-Path $rebootMarker) -Force | Out-Null
Remove-Item -LiteralPath $rebootMarker -Force -ErrorAction SilentlyContinue
Start-Transcript -Path (Join-Path $logDir 'install-driver.log') -Force | Out-Null

function Write-Log([string]$Message) {
    Write-Host $Message
}

function Wait-ServiceState([string]$Name, [string]$State, [int]$Seconds) {
    for ($i = 0; $i -lt ($Seconds * 2); $i++) {
        $query = & sc.exe query $Name 2>&1 | Out-String
        if ($query -match $State -or $query -match '1060') { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Remove-StaleServiceKey([string]$Key) {
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Test-Path -LiteralPath $Key)) { return $true }
        try {
            Remove-Item -LiteralPath $Key -Recurse -Force -ErrorAction Stop
            return $true
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    return $false
}

function Schedule-DriverReplace([string]$Source, [string]$Target) {
    $staged = $Target + '.new'
    Copy-Item -LiteralPath $Source -Destination $staged -Force
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class C2H6ONativeMoveFile {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, int dwFlags);
}
"@ -ErrorAction SilentlyContinue
    # MOVEFILE_REPLACE_EXISTING (1) | MOVEFILE_DELAY_UNTIL_REBOOT (4)
    $ok = [C2H6ONativeMoveFile]::MoveFileEx($staged, $Target, 5)
    if (-not $ok) { throw "MoveFileEx failed for $Target" }
    Set-Content -LiteralPath $rebootMarker -Value ("staged {0} -> {1}" -f $staged, $Target)
    Write-Log "staged replacement for reboot: $Target"
}

try {
    Write-Log '=== C2H6O driver install ==='
    $src = Join-Path $AppDir 'driver\C2H6O.sys'
    $dst = 'C:\Windows\System32\drivers\C2H6O.sys'
    $svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\C2H6O'

    if (-not (Test-Path $src)) { throw "missing driver: $src" }

    $bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
    if ($bcd -notmatch '(?im)^\s*testsigning\s+Yes\s*$') {
        throw '测试签名未启用。请先以管理员运行: bcdedit /set testsigning on，然后重启。'
    }

    $filters = (& fltmc.exe filters 2>&1 | Out-String)
    $minifilterLoaded = $filters -match '(?im)^\s*C2H6O\s'
    $minifilterReboot = $false
    if ($minifilterLoaded) {
        Write-Log 'Existing C2H6O filter loaded; unloading before upgrade.'
        & fltmc.exe unload C2H6O 2>&1 | Out-Host
        Start-Sleep -Seconds 3
        $filters = (& fltmc.exe filters 2>&1 | Out-String)
        if ($filters -match '(?im)^\s*C2H6O\s') {
            Write-Log 'C2H6O filter is busy; staging the new binary for reboot replacement.'
            Schedule-DriverReplace $src $dst
            $minifilterReboot = $true
        }
    }

    if (-not $minifilterReboot) {
        Copy-Item -LiteralPath $src -Destination $dst -Force
        Write-Log "copied driver -> $dst"
    }

    if (-not (Test-Path $svc)) {
        & sc.exe create C2H6O type= filesys start= demand error= normal binPath= $dst 2>&1 | Out-Host
        Start-Sleep -Seconds 2
        if (-not (Test-Path $svc)) { throw 'service key was not created' }
    }

    # Never delete the service key while FltMgr may still reference it.
    New-ItemProperty -Path $svc -Name 'ImagePath' -Value '\SystemRoot\System32\drivers\C2H6O.sys' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $svc -Name 'Group' -Value 'FSFilter Anti-Virus' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $svc -Name 'DependOnService' -Value @('FltMgr') -PropertyType MultiString -Force | Out-Null
    New-ItemProperty -Path $svc -Name 'SupportedFeatures' -Value 3 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $svc -Name 'Start' -Value 3 -PropertyType DWord -Force | Out-Null

    New-Item -Path "$svc\Instances" -Force | Out-Null
    # 升级时清掉 v2 留下的旧实例名；整条服务键绝不在驱动加载时删除。
    if (Test-Path "$svc\Instances\C2H6O") {
        Remove-Item -Path "$svc\Instances\C2H6O" -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-ItemProperty -Path "$svc\Instances" -Name 'DefaultInstance' -Value 'C2H6O Instance' -PropertyType String -Force | Out-Null
    New-Item -Path "$svc\Instances\C2H6O Instance" -Force | Out-Null
    New-ItemProperty -Path "$svc\Instances\C2H6O Instance" -Name 'Altitude' -Value '321000' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path "$svc\Instances\C2H6O Instance" -Name 'Flags' -Value 0 -PropertyType DWord -Force | Out-Null

    if (-not $minifilterReboot) {
        Write-Log 'Loading through FltMgr (not sc start).'
        & fltmc.exe load C2H6O 2>&1 | Out-Host
        Start-Sleep -Seconds 5

        $filters = (& fltmc.exe filters 2>&1 | Out-String)
        $instances = (& fltmc.exe instances 2>&1 | Out-String)
        Write-Log $filters
        Write-Log $instances
        if ($filters -notmatch '(?im)^\s*C2H6O\s') { throw 'C2H6O filter is not listed after fltmc load' }
        if ($instances -notmatch '(?im)C2H6O Instance') { throw 'C2H6O instance is not attached after fltmc load' }
    }

    # --- raw disk gate (WDM disk filter, separate from the minifilter) ---
    $dgSrc = Join-Path $AppDir 'driver\C2H6ODiskGuard.sys'
    $dgDst = 'C:\Windows\System32\drivers\C2H6ODiskGuard.sys'
    $dgSvc = 'HKLM:\SYSTEM\CurrentControlSet\Services\C2H6ODiskGuard'
    if (-not (Test-Path $dgSrc)) { throw "missing disk guard driver: $dgSrc" }

    $dgReboot = $false
    $dgService = Get-Service -Name 'C2H6ODiskGuard' -ErrorAction SilentlyContinue
    if ($null -ne $dgService) {
        $dgState = & sc.exe query C2H6ODiskGuard 2>&1 | Out-String
        if ($dgState -match 'RUNNING') {
            & sc.exe stop C2H6ODiskGuard 2>&1 | Out-Host
            if (-not (Wait-ServiceState 'C2H6ODiskGuard' 'STOPPED' 12)) {
                Write-Log 'C2H6ODiskGuard is busy; staging the new binary for reboot replacement.'
                Schedule-DriverReplace $dgSrc $dgDst
                $dgReboot = $true
            }
        }
        if (-not $dgReboot) {
            & sc.exe delete C2H6ODiskGuard 2>&1 | Out-Host
            for ($i = 0; $i -lt 20; $i++) {
                if (-not (Get-Service -Name 'C2H6ODiskGuard' -ErrorAction SilentlyContinue)) { break }
                Start-Sleep -Milliseconds 500
            }
            if (-not (Remove-StaleServiceKey $dgSvc)) {
                throw 'disk guard service key is still in use; reboot is required'
            }
        }
    }

    if (-not $dgReboot) {
        try {
            Copy-Item -LiteralPath $dgSrc -Destination $dgDst -Force
        }
        catch {
            Write-Log ("disk guard copy failed while loaded; staging for reboot: " + $_.Exception.Message)
            Schedule-DriverReplace $dgSrc $dgDst
            $dgReboot = $true
        }
    }

    if (-not $dgReboot) {
        # sc.exe refuses to create a service when a stale key already exists, and
        # SCM may keep a deleted service object marked-for-deletion for a moment.
        $dgCreated = $false
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            if (Test-Path $dgSvc) {
                Remove-Item -Path $dgSvc -Recurse -Force -ErrorAction SilentlyContinue
            }
            & sc.exe create C2H6ODiskGuard type= kernel start= system error= normal binPath= $dgDst 2>&1 | Out-Host
            Start-Sleep -Seconds 1
            if (Test-Path $dgSvc) {
                $dgCreated = $true
                break
            }
            Write-Log "disk guard service not visible after create (attempt $attempt); retrying"
        }
        if (-not $dgCreated) { throw 'disk guard service key was not created' }
        New-Item -Path (Join-Path $dgSvc 'Parameters') -Force | Out-Null

        & sc.exe start C2H6ODiskGuard 2>&1 | Out-Host
        if (-not (Wait-ServiceState 'C2H6ODiskGuard' 'RUNNING' 12)) {
            throw 'C2H6ODiskGuard did not reach RUNNING state'
        }
        $attached = (Get-ItemProperty -Path (Join-Path $dgSvc 'Parameters') -ErrorAction SilentlyContinue).AttachedDisks
        if ($null -eq $attached -or [int]$attached -lt 1) {
            throw "C2H6ODiskGuard is running but attached to 0 disks (AttachedDisks=$attached)"
        }
        Write-Log "disk guard attached to $attached disk(s)"
    }
    else {
        Write-Log 'disk guard replacement is staged; the existing filter stays active until reboot.'
        if (-not (Test-Path $dgSvc)) {
            & sc.exe create C2H6ODiskGuard type= kernel start= system error= normal binPath= $dgDst 2>&1 | Out-Host
            New-Item -Path (Join-Path $dgSvc 'Parameters') -Force | Out-Null
        }
        $attached = (Get-ItemProperty -Path (Join-Path $dgSvc 'Parameters') -ErrorAction SilentlyContinue).AttachedDisks
        Write-Log "existing disk guard AttachedDisks=$attached"
    }

    if ($minifilterReboot -or $dgReboot) {
        Add-Content -LiteralPath $rebootMarker -Value ("{0:yyyy-MM-dd HH:mm:ss} minifilterReboot={1} diskguardReboot={2}" -f (Get-Date), $minifilterReboot, $dgReboot)
        Write-Log '=== C2H6O driver staged; reboot required ==='
    }
    else {
        Remove-Item -LiteralPath $rebootMarker -Force -ErrorAction SilentlyContinue
        Write-Log '=== C2H6O driver install OK ==='
    }
}
finally {
    Stop-Transcript | Out-Null
}
