param(
    [string]$Sha = "",
    [string]$HostUrl = "http://10.0.2.2:8899"
)

# C2H6O WINVM 安装器模拟安装助手。
# 由 agent.bat 写出的 run.bat 在同一提升权限的交互桌面上启动。
# Inno Setup 的控件是自绘 VCL 窗口，没有 UIA Button/Invoke 模式，因此这里用
# 窗口标题识别向导阶段 + keybd_event 发送真实键盘操作：
#   语言页 Enter -> 主向导许可页 Tab/Up/Enter 接受许可 -> 逐页 Enter 推进 ->
#   等待解压完成 -> Enter 完成并触发安装后程序。
$ErrorActionPreference = "SilentlyContinue"
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class C2Win {
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [DllImport("user32.dll")] public static extern uint MapVirtualKey(uint code, uint mapType);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder sb, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder sb, int n);
    public delegate bool EnumChildProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumChildProc cb, IntPtr l);
    public static string ChildDump(IntPtr parent) {
        StringBuilder sb = new StringBuilder();
        try {
            EnumChildWindows(parent, delegate(IntPtr h, IntPtr l) {
                var c = new StringBuilder(128); GetClassName(h, c, 128);
                var t = new StringBuilder(256); GetWindowText(h, t, 256);
                string cls = c.ToString();
                string txt = t.ToString().Replace("\r", " ").Replace("\n", " ");
                if (cls.StartsWith("TNew") || cls == "Button" || cls == "Edit" || cls == "ComboBox" || cls == "SysListView32") {
                    if (sb.Length < 850) sb.Append(cls).Append("=").Append(txt).Append(";");
                }
                return true;
            }, IntPtr.Zero);
        } catch {}
        return sb.ToString();
    }
}
"@

$logPath = "C:\run\autoinstall.log"
try { Set-Content -LiteralPath $logPath -Value ("=== autoinstall start " + (Get-Date -Format "o") + " sha=" + $Sha) -Encoding UTF8 } catch {}

function Write-Log([string]$msg) {
    try { Add-Content -LiteralPath $logPath -Value ((Get-Date -Format "HH:mm:ss") + " " + $msg) -Encoding UTF8 } catch {}
}

function Tell-Host([string]$msg) {
    if (-not $Sha) { return }
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($msg)
        $req = [Net.HttpWebRequest]::Create($HostUrl + "/auto/" + $Sha)
        $req.Method = "POST"
        $req.Timeout = 1500
        $req.ReadWriteTimeout = 1500
        $req.ContentType = "text/plain; charset=utf-8"
        $req.ContentLength = $bytes.Length
        $st = $req.GetRequestStream()
        $st.Write($bytes, 0, $bytes.Length)
        $st.Close()
        $resp = $req.GetResponse()
        $resp.Close()
    } catch {}
}

function Get-FgInfo {
    $h = [C2Win]::GetForegroundWindow()
    $sb = New-Object Text.StringBuilder 512
    [void][C2Win]::GetWindowText($h, $sb, 512)
    $cb = New-Object Text.StringBuilder 256
    [void][C2Win]::GetClassName($h, $cb, 256)
    return @{ Hwnd = $h; Title = $sb.ToString(); Class = $cb.ToString() }
}

function Send-Key([byte]$vk, [bool]$extended = $false, [int]$hold = 45) {
    $scan = [byte]([C2Win]::MapVirtualKey([uint32]$vk, 0))
    $down = [uint32]0
    $up = [uint32]2
    if ($extended) { $down = 1; $up = 3 }
    [C2Win]::keybd_event($vk, $scan, $down, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds $hold
    [C2Win]::keybd_event($vk, $scan, $up, [UIntPtr]::Zero)
}

$VK_RETURN = [byte]0x0D
$VK_TAB = [byte]0x09
$VK_UP = [byte]0x26

Tell-Host "helper:start"
Write-Log "helper ready (keyboard mode)"
$deadline = (Get-Date).AddSeconds(62)
$actions = 0
$lastTitle = ""
$lastDiag = ""
$nextDiag = Get-Date

$langHwnd = [IntPtr]::Zero
$phase = "wait_lang"
$langSeen = Get-Date
$mainSeen = Get-Date
$licenseHandled = $false
$nextKey = Get-Date
$stepsDone = 0          # 许可页之后的前进 Enter 次数
$slowPhase = $false
$slowCount = 0

while ((Get-Date) -lt $deadline -and $actions -lt 30) {
    $fg = Get-FgInfo
    $title = [string]$fg.Title
    $hwnd = [IntPtr]$fg.Hwnd
    $now = Get-Date
    if ($title -ne $lastTitle) {
        $lastTitle = $title
        Write-Log ("fg title=[" + $title + "] class=" + $fg.Class)
    }
    if ($now -ge $nextDiag) {
        $diag = "diag:fg=" + $title + " phase=" + $phase + " steps=" + $stepsDone + " slow=" + $slowCount
        if ($diag -ne $lastDiag) {
            $lastDiag = $diag
            Tell-Host $diag
            Write-Log $diag
        }
        $nextDiag = $now.AddSeconds(4)
    }

    $isExitAsk = ($title -match '(?i)exit setup|退出安装|退出向导')
    $isLang = ($title -match '(?i)select setup language|setup language|选择.*语言|安装语言|语言选择')
    $isInstaller = ($title -match '(?i)setup|installer|install|安装') -and (-not $isLang) -and (-not $isExitAsk)

    if ($isExitAsk) {
        # Inno 的“确定退出安装？”默认焦点在“否”，按 Enter 继续安装
        Send-Key $VK_RETURN
        $actions++
        Write-Log "key|Enter (keep installing, dismiss Exit Setup)"
        Tell-Host "key|Enter (keep installing)"
        Start-Sleep -Milliseconds 900
    } elseif ($isLang) {
        if ($hwnd -ne $langHwnd) {
            $langHwnd = $hwnd
            $langSeen = $now
        }
        if ($phase -eq "wait_lang" -and $now -ge $langSeen.AddMilliseconds(700)) {
            Send-Key $VK_RETURN
            $actions++
            Write-Log "key|Enter (language)"
            Tell-Host "key|Enter (language)"
            $phase = "wait_main"
        }
    } elseif ($isInstaller) {
        if (-not $licenseHandled) {
            $licenseHandled = $true
            $mainSeen = $now
            $phase = "start_delay"
            Write-Log ("main wizard window [" + $title + "] hwnd=" + $hwnd)
            try {
                $dump = [C2Win]::ChildDump($hwnd)
                if ($dump) {
                    Write-Log ("children: " + $dump)
                    Tell-Host ("diag:children=" + $dump)
                }
            } catch {}
        }
        if ($phase -eq "start_delay" -and $now -ge $mainSeen.AddMilliseconds(1300)) {
            # 许可页：焦点在许可文本框，Tab 到已选中的“不接受”单选，Up 切到“接受”，Enter 触发默认下一步
            Send-Key $VK_TAB
            Start-Sleep -Milliseconds 260
            Send-Key $VK_UP $true
            Start-Sleep -Milliseconds 260
            Send-Key $VK_RETURN
            $actions++
            Write-Log "key|Tab-Up-Enter (accept license + next)"
            Tell-Host "key|Tab-Up-Enter (accept license + next)"
            $phase = "advance"
            $stepsDone = 0
            $nextKey = $now.AddMilliseconds(1500)
        } elseif ($phase -eq "advance" -and $now -ge $nextKey) {
            if ($stepsDone -lt 4) {
                Send-Key $VK_RETURN
                $actions++
                $stepsDone++
                Write-Log ("key|Enter advance " + $stepsDone)
                Tell-Host ("key|Enter advance " + $stepsDone)
                if ($stepsDone -ge 4) {
                    # 应该已点下 Install，进入解压阶段；静默等待安装完成
                    $phase = "installing_wait"
                    $nextKey = $now.AddSeconds(12)
                } else {
                    $nextKey = $now.AddMilliseconds(1400)
                }
            }
        } elseif ($phase -eq "installing_wait" -and $now -ge $nextKey) {
            $phase = "finish"
            $slowCount = 0
            $nextKey = $now
        } elseif ($phase -eq "finish" -and $now -ge $nextKey -and $slowCount -lt 4) {
            Send-Key $VK_RETURN
            $actions++
            $slowCount++
            Write-Log ("key|Enter finish " + $slowCount)
            Tell-Host ("key|Enter finish " + $slowCount)
            $nextKey = $now.AddSeconds(2)
        }
    }
    Start-Sleep -Milliseconds 180
}

Write-Log ("helper done actions=" + $actions + " steps=" + $stepsDone + " slow=" + $slowCount)
Tell-Host ("helper:done actions=" + $actions)