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
    try {
        $v = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' `
                -Name 'UEFISecureBootEnabled' -ErrorAction Stop).UEFISecureBootEnabled
        return ([int]$v -eq 1)
    } catch {
        return $false
    }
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
if (-not $detail) { $detail = 'bcdedit did not enable testsigning' }
Write-Log ("testsigning still off: " + $detail)
Write-Status 'failed' $detail 3
Write-Host 'testsigning could not be enabled'
exit 3
