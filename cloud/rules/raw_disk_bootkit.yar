rule Raw_Disk_Bootkit_Writer
{
    meta:
        description = "Dropper that can write MBR/GPT through raw disk access"
        severity = "medium"
        author = "C2H6O"
    strings:
        $raw1 = "PhysicalDrive" ascii wide nocase
        $raw2 = "IOCTL_DISK_SET_DRIVE_LAYOUT" ascii wide
        $raw3 = "IOCTL_DISK_UPDATE_PROPERTIES" ascii wide
        $boot1 = "bootkit" ascii wide nocase
        $boot2 = "bootmgr" ascii wide nocase
        $boot3 = "boot sector" ascii wide nocase
        $boot4 = "MBR" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($raw*) or ($raw1 and 1 of ($boot*)) or 2 of ($boot*))
}
