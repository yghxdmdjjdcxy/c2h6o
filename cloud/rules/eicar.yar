rule EICAR_Test_File
{
    meta:
        description = "EICAR 标准反病毒测试文件（仅用于验证扫描链路）"
        severity = "high"
    strings:
        $a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $a
}
