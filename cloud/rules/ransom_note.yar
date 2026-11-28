rule RansomNote_Generic
{
    meta:
        description = "通用勒索说明文本特征（粗筛，易误报，给 observe 档）"
        severity = "low"
    strings:
        $a1 = "your files have been encrypted" nocase ascii wide
        $a2 = "pay the ransom" nocase ascii wide
        $a3 = "decrypt your files" nocase ascii wide
        $b1 = ".locked" ascii
    condition:
        2 of them
}
