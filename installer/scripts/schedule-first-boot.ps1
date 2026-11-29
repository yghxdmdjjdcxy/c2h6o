param(
    [Parameter(Mandatory = $true)][string]$AppDir
)

# 登记一个 SYSTEM 权限的开机任务：在启用测试签名后的第一次开机时安装内核驱动。
# 任务在首次执行成功后由 first-boot-driver.ps1 自行注销，保证只跑一次。

$ErrorActionPreference = 'Stop'

$worker = Join-Path $AppDir 'scripts\first-boot-driver.ps1'
if (-not (Test-Path -LiteralPath $worker)) {
    throw "missing first boot worker: $worker"
}

$taskName = 'FirstBootDriver'
$taskPath = '\C2H6O\'

$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $worker + '"')

$trigger = New-ScheduledTaskTrigger -AtStartup

$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force `
    -Description '在开启测试签名后的首次开机安装 C2H6O 内核驱动与策略服务' | Out-Null

$logDir = 'C:\C2H6O\data'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
Add-Content -Path (Join-Path $logDir 'protection-mode.log') `
    -Value ("{0:yyyy-MM-dd HH:mm:ss.fff} scheduled {1}{2}" -f (Get-Date), $taskPath, $taskName)

Write-Host "scheduled $taskPath$taskName"
