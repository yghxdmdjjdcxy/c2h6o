rule Fake_BSOD_ScreenLocker
{
    meta:
        description = "伪造 Windows 更新/蓝屏画面并诱导重装的屏幕锁样本"
        severity = "high"
        family = "screen_locker"
    strings:
        $a1 = "Your computer is not working right now" nocase ascii wide
        $a2 = "reinstall the system" nocase ascii wide
        $a3 = "STOP: Null" nocase ascii wide
        $b1 = "Windows Update" nocase ascii wide
        $c1 = "If your important data is not backed up, it will be lost" nocase ascii wide
    condition:
        (2 of ($a*)) or ($b1 and 1 of ($a*)) or $c1
}
