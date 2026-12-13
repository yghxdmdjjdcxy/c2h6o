/*
  C2H6O compound-content rules v2.
  Every rule requires a behavior combination; a product name, URL, API name or
  administrative switch alone is intentionally insufficient.
*/

rule C2H6O_Ps_Bits_Drop_Execute
{
    meta:
        description = "BITS download followed by explicit executable launch"
        severity = "high"
    strings:
        $d = "Start-BitsTransfer" ascii wide nocase
        $dst = "-Destination" ascii wide nocase
        $run = "Start-Process" ascii wide nocase
        $exe = ".exe" ascii wide nocase
    condition:
        all of them
}

rule C2H6O_CertUtil_Remote_Decode
{
    meta:
        description = "CertUtil remote fetch combined with binary decode/output"
        severity = "medium"
    strings:
        $tool = "certutil" ascii wide nocase
        $fetch = "-urlcache" ascii wide nocase
        $decode = "-decode" ascii wide nocase
        $url1 = "http://" ascii wide nocase
        $url2 = "https://" ascii wide nocase
        $exe = ".exe" ascii wide nocase
        $dll = ".dll" ascii wide nocase
    condition:
        $tool and $fetch and $decode and 1 of ($url*) and 1 of ($exe,$dll)
}

rule C2H6O_Macro_Autoexec_Drop
{
    meta:
        description = "Auto-start macro combining process launch and file/stream write"
        severity = "high"
    strings:
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $shell1 = "WScript.Shell" ascii wide nocase
        $shell2 = "Shell(" ascii wide nocase
        $write1 = "ADODB.Stream" ascii wide nocase
        $write2 = "WriteLine" ascii wide nocase
        $write3 = "PutCreate" ascii wide nocase
    condition:
        1 of ($auto*) and 1 of ($shell*) and 1 of ($write*)
}

rule C2H6O_Js_ActiveX_Dropper
{
    meta:
        description = "Script ActiveX process and stream objects around an executable payload"
        severity = "high"
    strings:
        $ax = "ActiveXObject" ascii wide nocase
        $shell = "WScript.Shell" ascii wide nocase
        $stream = "ADODB.Stream" ascii wide nocase
        $exe = ".exe" ascii wide nocase
    condition:
        all of them
}

rule C2H6O_Mshta_Script_Protocol
{
    meta:
        description = "MSHTA combined with inline script protocol and HTML application execution"
        severity = "high"
    strings:
        $tool = "mshta" ascii wide nocase
        $proto1 = "javascript:" ascii wide nocase
        $proto2 = "vbscript:" ascii wide nocase
        $run = "RunHTMLApplication" ascii wide nocase
    condition:
        $tool and 1 of ($proto*) and $run
}

rule C2H6O_Process_Hollowing_Sequence
{
    meta:
        description = "PE containing a process-hollowing API sequence"
        severity = "high"
    strings:
        $map = "NtUnmapViewOfSection" ascii
        $write = "WriteProcessMemory" ascii
        $context = "SetThreadContext" ascii
        $resume = "ResumeThread" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule C2H6O_Defender_Tamper_Command
{
    meta:
        description = "Defender preference change combining realtime disable and exclusions"
        severity = "medium"
    strings:
        $set = "Set-MpPreference" ascii wide nocase
        $add = "Add-MpPreference" ascii wide nocase
        $disable = "DisableRealtimeMonitoring" ascii wide nocase
        $exclude = "ExclusionPath" ascii wide nocase
    condition:
        1 of ($set,$add) and $disable and $exclude
}
