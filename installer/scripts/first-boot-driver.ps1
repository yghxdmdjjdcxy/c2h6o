param(
    [string]$AppDir = (Split-Path $PSScriptRoot -Parent)
)

# 由计划任务 C2H6O\FirstBootDriver 在开机时以 SYSTEM 身份调用。
# 职责：确认测试签名已生效 -> 安装内核驱动 -> 注册并启动策略服务 -> 注销自身。

$ErrorActionPreference = 'Continue'

$logDir = 'C:\C2H6O\data'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$logPath = Join-Path $logDir 'first-boot-driver.log'
$statusPath = Join-Path $logDir 'first-boot-driver.json'

function Write-Log([string]$Message) {
    Add-Content -Path $logPath -Value ("{0:yyyy-MM-dd HH:mm:ss.fff} {1}" -f (Get-Date), $Message)
}

function Write-Status([string]$State, [string]$Detail) {
    $o = [ordered]@{ state = $State; detail = $Detail; time = (Get-Date).ToString('o'); appDir = $AppDir }
    ($o | ConvertTo-Json -Compress) | Set-Content -LiteralPath $statusPath -Encoding UTF8
}

function Remove-Self {
    try {
        Unregister-ScheduledTask -TaskName 'FirstBootDriver' -TaskPath '\C2H6O\' -Confirm:$false -ErrorAction Stop
        Write-Log 'boot task unregistered'
    } catch {
        Write-Log ("boot task unregister failed: " + $_.Exception.Message)
    }
}

Write-Log '=== C2H6O first boot driver install ==='
Write-Status 'starting' 'boot task started'

# 等 SCM 与 FltMgr 初始化完成，避免开机瞬间 fltmc 加载失败
Start-Sleep -Seconds 25

$bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
if ($bcd -notmatch '(?im)^\s*testsigning\s+Yes\s*$') {
    Write-Log 'testsigning not enabled at first boot; driver install aborted'
    Write-Status 'failed' 'testsigning not enabled at first boot'
    Remove-Self
    exit 2
}

$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$driverScript = Join-Path $AppDir 'scripts\install-driver.ps1'
$serviceScript = Join-Path $AppDir 'scripts\install-policy-service.ps1'

$driverOk = $false
for ($attempt = 1; $attempt -le 3; $attempt++) {
    Write-Log "install-driver attempt $attempt"
    & $ps -NoProfile -ExecutionPolicy Bypass -File $driverScript -AppDir $AppDir
    $code = $LASTEXITCODE
    Write-Log "install-driver exit=$code"
    if ($code -eq 0) {
        $driverOk = $true
        break
    }
    Start-Sleep -Seconds 30
}

if (-not $driverOk) {
    Write-Log 'driver install failed after 3 attempts'
    Write-Status 'failed' 'driver install failed; see C:\C2H6O\install-driver.log'
    # 保留任务，下次开机再试，避免用户彻底失去内核防护
    exit 1
}

& $ps -NoProfile -ExecutionPolicy Bypass -File $serviceScript -AppDir $AppDir
$svcCode = $LASTEXITCODE
Write-Log "install-policy-service exit=$svcCode"

Remove-Self

if ($svcCode -eq 0) {
    Write-Status 'ok' 'driver installed and policy service running'
    Write-Log '=== first boot install OK ==='
    exit 0
}

Write-Status 'partial' ("driver installed but policy service exit=" + $svcCode)
exit 3
