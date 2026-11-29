param(
    [Parameter(Mandatory = $true)][string]$AppDir,
    [switch]$EnableTestsigning
)

# 退出码约定（安装器据此分支）：
#   0  = 测试签名已开启
#   10 = 本次刚开启，需要重启后驱动才会加载
#   2  = 无法开启（通常是固件安全启动拦截）
#   1  = 其他错误

$ErrorActionPreference = 'Stop'
$logDir = 'C:\C2H6O\data'

function Write-Log([string]$Message) {
    try {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Add-Content -Path (Join-Path $logDir 'protection-mode.log') `
            -Value ("{0:yyyy-MM-dd HH:mm:ss.fff} {1}" -f (Get-Date), $Message)
    } catch { }
}

function Test-Testsigning {
    $out = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
    return ($out -match '(?im)^\s*testsigning\s+Yes\s*$')
}

if (Test-Testsigning) {
    Write-Log 'testsigning already enabled'
    Write-Host 'testsigning already enabled'
    exit 0
}

if (-not $EnableTestsigning) {
    Write-Log 'testsigning disabled; driver mode cannot start'
    exit 1
}

$output = (& bcdedit.exe /set testsigning on 2>&1 | Out-String).Trim()
Write-Log ("bcdedit /set testsigning on: " + $output)

if (-not (Test-Testsigning)) {
    # 安全启动开启时 bcdedit 会返回「该值受安全启动策略保护」
    Write-Log 'testsigning still disabled after set (secure boot blocked it)'
    exit 2
}

Write-Log 'testsigning enabled; reboot required before driver load'
Write-Host 'testsigning enabled; reboot required'
exit 10
