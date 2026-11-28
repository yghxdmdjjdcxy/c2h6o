rule PS_EncodedCommand_Pattern
{
    meta:
        description = "脚本里出现 PowerShell -EncodedCommand / FromBase64String 组合"
        severity = "medium"
    strings:
        $a = "-EncodedCommand" nocase ascii wide
        $b = "FromBase64String" nocase ascii wide
        $c = "-nop -w hidden" nocase ascii wide
    condition:
        any of ($a, $c) and $b
}
