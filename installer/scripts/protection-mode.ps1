param(
    [Parameter(Mandatory = $true)][string]$AppDir,
    [string]$Mode = 'driver'
)

# 退出码：
#   0  = 测试签名已开启
#   10 = 本次刚开启，需要重启
#   11 = 驱动已经加载，不需要再动测试签名
#   2  = 固件安全启动拒绝开启测试签名
#   3  = 其他失败（看 json 里的 detail）
#
# 结果同时写到 C:\C2H6O\data\protection-mode.json，安装器读文件而不是只信退出码。

$ErrorActionPreference = 'Continue'
$logDir = 'C:\C2H6O\data'
$statusPath = Join-Path $logDir 'protection-mode.json'

function Write-Log([string]$Message) {
    try {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Add-Content -Path (Join-Path $logDir 'protection-mode.log') `
            -Value ("{0:yyyy-MM-dd HH:mm:ss.fff} {1}" -f (Get-Date), $Message)
    } catch { }
}

function Write-Status([string]$State, [string]$Detail, [int]$Code) {
    try {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        $o = [ordered]@{ state = $State; detail = $Detail; exitCode = $Code; time = (Get-Date).ToString('o') }
        ($o | ConvertTo-Json -Compress) | Set-Content -LiteralPath $statusPath -Encoding UTF8
    } catch { }
}

# 不把 stderr 变成终止错误：PowerShell 5.1 里 2>&1 配 ErrorActionPreference=Stop 会抛
# NativeCommandError，bcdedit 只要往 stderr 写一行，整个脚本就以 1 退出。
function Invoke-Bcdedit([string[]]$Arguments) {
    $text = @()
    $err = @()
    $out = & bcdedit.exe @Arguments 2>&1
    foreach ($line in $out) {
        if ($line -is [System.Management.Automation.ErrorRecord]) { $err += $line.ToString() }
        else { $text += [string]$line }
    }
    return [pscustomobject]@{
        Code   = $LASTEXITCODE
        Text   = ($text -join "`n")
        Errors = ($err -join "`n")
    }
}

function Get-TestsigningOn {
    $r = Invoke-Bcdedit @('/enum', '{current}')
    return ($r.Text -match '(?im)^\s*testsigning\s+Yes\s*$')
}

function Get-SecureBootOn {
    # 注册表是主路，Confirm-SecureBootUEFI 是兜底：有些固件/精简系统上
    # SecureBoot\State 键不存在，只看注册表会把"安全启动开着"误判成没开，
    # 于是 bcdedit 写进去又被固件抹掉，最后只能报一个没头没脑的 exit 3。
    try {
        $v = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' `
                -Name 'UEFISecureBootEnabled' -ErrorAction Stop).UEFISecureBootEnabled
        if ([int]$v -eq 1) { return $true }
    } catch { }

    try {
        if (Confirm-SecureBootUEFI -ErrorAction Stop) { return $true }
    } catch { }

    return $false
}

function Get-FilterLoaded {
    try {
        $f = (& fltmc.exe filters 2>&1 | Out-String)
        return ($f -match '(?im)^\s*C2H6O\s')
    } catch {
        return $false
    }
}

Write-Log ("mode=" + $Mode)

if ($Mode -ne 'driver') {
    Write-Status 'user-mode' 'driver mode not requested' 0
    Write-Host 'user-mode'
    exit 0
}

if (Get-FilterLoaded) {
    Write-Log 'C2H6O filter already loaded; no need to touch testsigning'
    Write-Status 'already-loaded' 'C2H6O minifilter is loaded' 11
    Write-Host 'already-loaded'
    exit 11
}

if (Get-TestsigningOn) {
    Write-Log 'testsigning already enabled'
    Write-Status 'enabled' 'testsigning already enabled' 0
    Write-Host 'testsigning already enabled'
    exit 0
}

if (Get-SecureBootOn) {
    Write-Log 'secure boot is on; testsigning cannot be enabled'
    Write-Status 'secureboot-blocked' 'UEFI Secure Boot is enabled; Windows will not allow testsigning' 2
    Write-Host 'secureboot-blocked'
    exit 2
}

$set = Invoke-Bcdedit @('/set', 'testsigning', 'on')
Write-Log ("bcdedit /set testsigning on -> code=" + $set.Code + " out=" + $set.Text + " err=" + $set.Errors)

if (Get-TestsigningOn) {
    Write-Status 'pending-reboot' 'testsigning enabled; reboot required' 10
    Write-Host 'testsigning enabled; reboot required'
    exit 10
}

$detail = ($set.Errors + ' ' + $set.Text).Trim()
if (-not $detail) { $detail = 'bcdedit reported success but testsigning is still off' }

# bcdedit 返回 0 却读不回来，现实中只有一种常见解释：固件/策略把这次写入吞了
# （安全启动开着，或者机器受 Intune/组策略的测试签名限制）。这种情况不是"装坏了"，
# 按"固件阻止"上报，让安装器降级到用户态，而不是把整个安装中断。
Write-Log ("testsigning still off: " + $detail + " -> treated as firmware-blocked")
Write-Status 'firmware-blocked' $detail 2
Write-Host 'firmware-blocked'
exit 2
