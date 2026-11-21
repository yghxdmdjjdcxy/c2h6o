param(
    [Parameter(Mandatory = $true)][string]$AppDir
)

$ErrorActionPreference = 'Stop'
$taskName = 'C2H6O Policy'
$serviceExe = Join-Path $AppDir 'service\C2H6O.Service.exe'

if (-not (Test-Path $serviceExe)) { throw "missing policy service: $serviceExe" }

# Sandboxie-Plus needs an interactive desktop. Running the policy service as
# SYSTEM in session 0 makes Start.exe unusable, so register it for the current
# administrator in the interactive session instead.
$currentUser = if ([string]::IsNullOrWhiteSpace($env:USERDOMAIN)) { $env:USERNAME } else { "$env:USERDOMAIN\$env:USERNAME" }

$action = New-ScheduledTaskAction -Execute $serviceExe -WorkingDirectory (Split-Path $serviceExe)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest

Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Host "policy task registered for $currentUser : $taskName"
