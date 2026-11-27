/*
  C2H6O baseline triage rules.
  Deliberately few and coarse: these exist so the scanner has a second
  opinion beyond hashes while the real corpus is being collected. Every
  rule here is a detection signature, not a capability.
*/

rule C2H6O_EICAR_Test_String
{
    meta:
        description = "EICAR antivirus test file"
        severity = "high"
    strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii wide
    condition:
        any of them
}

rule C2H6O_Ps_Download_Cradle
{
    meta:
        description = "PowerShell download-and-execute cradle"
        severity = "high"
    strings:
        $a = "DownloadString" ascii nocase
        $b = "FromBase64String" ascii nocase
        $c = "-ExecutionPolicy Bypass" ascii nocase
        $d = "IEX(" ascii nocase
        $e = "Net.WebClient" ascii nocase
    condition:
        2 of them
}

rule C2H6O_Credential_Dump_Strings
{
    meta:
        description = "Credential dumping tooling indicators"
        severity = "high"
    strings:
        $a = "sekurlsa::logonpasswords" ascii
        $b = "MiniDumpWriteDump" ascii
        $c = "lsass.exe" ascii nocase
        $d = "PPLdump" ascii nocase
    condition:
        2 of them
}

rule C2H6O_Injection_Api_Trio
{
    meta:
        description = "Remote process injection API triple"
        severity = "medium"
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
        $d = "NtUnmapViewOfSection" ascii
    condition:
        3 of them
}

rule C2H6O_Ransomware_Note_Text
{
    meta:
        description = "Ransom note wording found in binaries or dropped notes"
        severity = "high"
    strings:
        $a = "Your files have been encrypted" ascii wide nocase
        $b = "recover your files" ascii wide nocase
        $c = "DECRYPT_INSTRUCTIONS" ascii wide nocase
        $d = "your data is encrypted" ascii wide nocase
    condition:
        2 of them
}

rule C2H6O_Tiny_Packed_Pe
{
    meta:
        description = "Very small packed PE, typical of loaders"
        severity = "medium"
    strings:
        $mz = { 4D 5A }
        $upx = "UPX!" ascii
        $vmp = ".vmp" ascii nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and ($upx or $vmp)
}
