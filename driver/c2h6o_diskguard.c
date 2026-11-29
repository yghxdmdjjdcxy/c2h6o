/*
 * c2h6o_diskguard.c — raw disk write gate.
 *
 * The minifilter cannot see writes that bypass the filesystem, so an MBR
 * bootkit dropper can open \\.\PhysicalDriveN and rewrite sector 0 without
 * ever touching a file. This WDM filter attaches above every disk device
 * (\Device\HarddiskN\DR0) and:
 *   - denies write-access opens of the raw disk for non-whitelisted processes;
 *   - denies IRP_MJ_WRITE on the disk device;
 *   - denies partition-table / SCSI-ATA pass-through write IOCTLs.
 *
 * Whitelisted: System (PID 4), C2H6O.Service, and a small set of disk
 * maintenance tools. Extra names can be supplied through the service key:
 *   HKLM\SYSTEM\CurrentControlSet\Services\C2H6ODiskGuard\Parameters
 *     AllowedImages (REG_MULTI_SZ)
 */

#include <ntifs.h>
#include <ntdddisk.h>
#include <ntddscsi.h>
#include <ntstrsafe.h>

#define C2H6O_DISK_TAG 'D6C2'
#define C2H6O_DISK_MAX 16
#define C2H6O_EXTRA_MAX 8
#define C2H6O_EXTRA_LEN 64

#ifndef MAXIMUM_ALLOWED
#define MAXIMUM_ALLOWED 0x02000000
#endif

/* MAXIMUM_ALLOWED is a write request too: a caller can open with only that
 * bit and the I/O manager grants FILE_GENERIC_WRITE inside the create. Without
 * it, a raw \\.\PhysicalDrive0 handle can bypass the access check entirely. */
#define C2H6O_DENY_WRITE_MASK \
    (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_GENERIC_WRITE | \
     GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)

#define IOCTL_C2H6O_DISKGUARD_STATS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _C2H6O_DISK_STATS {
    LONGLONG Blocked;
    LONGLONG Allowed;
    ULONG Attached;
    ULONG LastPid;
    ULONG LastIoControl;
} C2H6O_DISK_STATS, *PC2H6O_DISK_STATS;

typedef struct _C2H6O_DISK_EXT {
    PDEVICE_OBJECT FilterDevice;
    PDEVICE_OBJECT LowerDevice;
    PFILE_OBJECT TargetFile;
    ULONG Index;
    BOOLEAN Used;
} C2H6O_DISK_EXT, *PC2H6O_DISK_EXT;

static PDEVICE_OBJECT g_Control = NULL;
static PDRIVER_OBJECT g_Driver = NULL;
static C2H6O_DISK_EXT g_Disks[C2H6O_DISK_MAX];
static volatile LONG64 g_Blocked = 0;
static volatile LONG64 g_Allowed = 0;
static volatile LONG g_Attached = 0;
static ULONG g_LastPid = 0;
static ULONG g_LastIoctl = 0;
static WCHAR g_Extra[C2H6O_EXTRA_MAX][C2H6O_EXTRA_LEN];
static ULONG g_ExtraCount = 0;

static const WCHAR* g_DefaultAllowed[] = {
    L"C2H6O.Service.exe",
    L"diskpart.exe",
    L"chkdsk.exe",
    L"format.com",
    L"bootrec.exe",
    L"bcdboot.exe",
    L"dism.exe",
    L"wbadmin.exe",
    L"defrag.exe",
    L"repair-bde.exe",
    L"manage-bde.exe",
    L"vssadmin.exe",
    L"svchost.exe",
    L"mmc.exe",
    L"dfrgui.exe",
    L"WmiPrvSE.exe",
    L"vds.exe",
    L"diskshadow.exe"
};

static BOOLEAN C2H6OEndsWith(_In_ const UNICODE_STRING* Text, _In_ const WCHAR* Suffix)
{
    ULONG textLen, suffixLen, i;
    if (Text == NULL || Text->Buffer == NULL || Suffix == NULL) return FALSE;
    textLen = Text->Length / sizeof(WCHAR);
    {
        size_t suffixChars = 0;
        if (!NT_SUCCESS(RtlStringCchLengthW(Suffix, C2H6O_EXTRA_LEN, &suffixChars))) return FALSE;
        suffixLen = (ULONG)suffixChars;
    }
    if (suffixLen == 0 || textLen < suffixLen) return FALSE;
    for (i = 0; i < suffixLen; i++) {
        WCHAR a = RtlUpcaseUnicodeChar(Text->Buffer[textLen - suffixLen + i]);
        WCHAR b = RtlUpcaseUnicodeChar(Suffix[i]);
        if (a != b) return FALSE;
    }
    return TRUE;
}

static BOOLEAN C2H6OContainsInsensitive(_In_ const UNICODE_STRING* Text, _In_ const WCHAR* Needle)
{
    ULONG textLen, needleLen, i, j;
    if (Text == NULL || Text->Buffer == NULL || Needle == NULL) return FALSE;
    textLen = Text->Length / sizeof(WCHAR);
    {
        size_t chars = 0;
        if (!NT_SUCCESS(RtlStringCchLengthW(Needle, C2H6O_EXTRA_LEN, &chars))) return FALSE;
        needleLen = (ULONG)chars;
    }
    if (needleLen == 0 || textLen < needleLen) return FALSE;
    for (i = 0; i + needleLen <= textLen; i++) {
        for (j = 0; j < needleLen; j++) {
            if (RtlUpcaseUnicodeChar(Text->Buffer[i + j]) != RtlUpcaseUnicodeChar(Needle[j])) break;
        }
        if (j == needleLen) return TRUE;
    }
    return FALSE;
}

static BOOLEAN C2H6OIsAllowedProcess(VOID)
{
    PEPROCESS process = PsGetCurrentProcess();
    UNICODE_STRING* image = NULL;
    BOOLEAN allowed = FALSE;
    ULONG i;

    if ((ULONG)(ULONG_PTR)PsGetCurrentProcessId() == 4) return TRUE;   /* System */

    if (!NT_SUCCESS(SeLocateProcessImageName(process, &image)) || image == NULL)
    {
        return FALSE;   /* no image path: fail closed */
    }

    for (i = 0; i < RTL_NUMBER_OF(g_DefaultAllowed); i++) {
        if (!C2H6OEndsWith(image, g_DefaultAllowed[i])) continue;
        /* System tools must live in System32; the service must run from its
         * own install directory. A malware copy named diskpart.exe elsewhere
         * must not inherit the whitelist. */
        if (i == 0) {
            if (C2H6OContainsInsensitive(image, L"\\Program Files\\C2H6O\\") ||
                C2H6OContainsInsensitive(image, L"\\Program Files (x86)\\C2H6O\\")) allowed = TRUE;
        } else {
            if (C2H6OContainsInsensitive(image, L"\\Windows\\System32\\")) allowed = TRUE;
        }
        if (allowed) break;
    }
    if (!allowed) {
        for (i = 0; i < g_ExtraCount; i++) {
            if (C2H6OEndsWith(image, g_Extra[i])) { allowed = TRUE; break; }
        }
    }

    ExFreePool(image);
    return allowed;
}

static NTSTATUS C2H6OCompleteIrp(_In_ PIRP Irp, _In_ NTSTATUS Status)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS C2H6OPassThrough(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    PC2H6O_DISK_EXT ext = (PC2H6O_DISK_EXT)DeviceObject->DeviceExtension;
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

static BOOLEAN C2H6OIsWriteScsiOpcode(_In_ UCHAR Opcode)
{
    switch (Opcode) {
    case 0x04:  /* FORMAT UNIT */
    case 0x0A:  /* WRITE(6) */
    case 0x2A:  /* WRITE(10) */
    case 0x41:  /* WRITE SAME(10) */
    case 0x42:  /* UNMAP */
    case 0x48:  /* SANITIZE */
    case 0x8A:  /* WRITE(16) */
    case 0x93:  /* WRITE SAME(16) */
    case 0xAA:  /* WRITE(12) */
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOLEAN C2H6OIsDangerousIoctl(_In_ PIRP Irp, _In_ ULONG Code)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;

    switch (Code) {
    case IOCTL_DISK_SET_DRIVE_LAYOUT_EX:
    case IOCTL_DISK_SET_PARTITION_INFO_EX:
    case IOCTL_DISK_UPDATE_PROPERTIES:
    case IOCTL_DISK_GROW_PARTITION:
        return TRUE;

    case IOCTL_SCSI_PASS_THROUGH:
    case IOCTL_SCSI_PASS_THROUGH_DIRECT:
        if (buffer != NULL && sp->Parameters.DeviceIoControl.InputBufferLength >= 1) {
            UCHAR opcode = 0;
            if (Code == IOCTL_SCSI_PASS_THROUGH) {
                PSCSI_PASS_THROUGH p = (PSCSI_PASS_THROUGH)buffer;
                if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(SCSI_PASS_THROUGH))
                    opcode = p->Cdb[0];
            } else {
                PSCSI_PASS_THROUGH_DIRECT p = (PSCSI_PASS_THROUGH_DIRECT)buffer;
                if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(SCSI_PASS_THROUGH_DIRECT))
                    opcode = p->Cdb[0];
            }
            if (opcode != 0) return C2H6OIsWriteScsiOpcode(opcode);
        }
        return FALSE;   /* read-only or malformed: let it through */

    case IOCTL_ATA_PASS_THROUGH:
    case IOCTL_ATA_PASS_THROUGH_DIRECT:
        return TRUE;    /* ATA taskfile writes are not parsed here */
    }
    return FALSE;
}

static NTSTATUS C2H6OCreate(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    if (DeviceObject == g_Control) {
        Irp->IoStatus.Information = 0;
        return C2H6OCompleteIrp(Irp, STATUS_SUCCESS);
    }

    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG access = 0;
    if (sp->Parameters.Create.SecurityContext != NULL)
        access = sp->Parameters.Create.SecurityContext->DesiredAccess;

    if ((access & C2H6O_DENY_WRITE_MASK) != 0 &&
        !C2H6OIsAllowedProcess())
    {
        InterlockedIncrement64(&g_Blocked);
        g_LastPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        DbgPrint("C2H6O: denied raw disk write open pid=%lu\n", g_LastPid);
        return C2H6OCompleteIrp(Irp, STATUS_ACCESS_DENIED);
    }

    InterlockedIncrement64(&g_Allowed);
    return C2H6OPassThrough(DeviceObject, Irp);
}

static NTSTATUS C2H6OClose(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    if (DeviceObject == g_Control) return C2H6OCompleteIrp(Irp, STATUS_SUCCESS);
    return C2H6OPassThrough(DeviceObject, Irp);
}

static NTSTATUS C2H6OWrite(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    if (DeviceObject == g_Control) return C2H6OCompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST);

    /* Paging writes (pagefile, mapped file writeback) are issued by the
     * memory manager with no user process context. Rejecting them can deadlock
     * or bugcheck the machine under memory pressure. */
    if ((Irp->Flags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) != 0)
    {
        InterlockedIncrement64(&g_Allowed);
        return C2H6OPassThrough(DeviceObject, Irp);
    }

    if (!C2H6OIsAllowedProcess()) {
        InterlockedIncrement64(&g_Blocked);
        g_LastPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        return C2H6OCompleteIrp(Irp, STATUS_ACCESS_DENIED);
    }
    InterlockedIncrement64(&g_Allowed);
    return C2H6OPassThrough(DeviceObject, Irp);
}

static NTSTATUS C2H6ODeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);

    if (DeviceObject == g_Control) {
        if (sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_C2H6O_DISKGUARD_STATS &&
            sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(C2H6O_DISK_STATS) &&
            Irp->AssociatedIrp.SystemBuffer != NULL)
        {
            PC2H6O_DISK_STATS stats = (PC2H6O_DISK_STATS)Irp->AssociatedIrp.SystemBuffer;
            ULONG i, attached = 0;
            for (i = 0; i < C2H6O_DISK_MAX; i++) if (g_Disks[i].Used) attached++;
            stats->Blocked = g_Blocked;
            stats->Allowed = g_Allowed;
            stats->Attached = attached;
            stats->LastPid = g_LastPid;
            stats->LastIoControl = g_LastIoctl;
            Irp->IoStatus.Information = sizeof(C2H6O_DISK_STATS);
            return C2H6OCompleteIrp(Irp, STATUS_SUCCESS);
        }
        return C2H6OCompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST);
    }

    if (!C2H6OIsAllowedProcess() &&
        C2H6OIsDangerousIoctl(Irp, sp->Parameters.DeviceIoControl.IoControlCode))
    {
        InterlockedIncrement64(&g_Blocked);
        g_LastPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        g_LastIoctl = sp->Parameters.DeviceIoControl.IoControlCode;
        DbgPrint("C2H6O: denied raw disk ioctl=%08lx pid=%lu\n", g_LastIoctl, g_LastPid);
        return C2H6OCompleteIrp(Irp, STATUS_ACCESS_DENIED);
    }

    InterlockedIncrement64(&g_Allowed);
    return C2H6OPassThrough(DeviceObject, Irp);
}

static NTSTATUS C2H6ODefault(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    if (DeviceObject == g_Control) return C2H6OCompleteIrp(Irp, STATUS_SUCCESS);
    return C2H6OPassThrough(DeviceObject, Irp);
}

static VOID C2H6OReadAllowedImages(VOID)
{
    UNICODE_STRING keyPath;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    UCHAR buffer[2048];
    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buffer;
    UNICODE_STRING valueName;
    NTSTATUS status;
    ULONG fullLen;
    WCHAR* p;

    g_ExtraCount = 0;
    RtlInitUnicodeString(&keyPath,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\C2H6ODiskGuard\\Parameters");
    RtlInitUnicodeString(&valueName, L"AllowedImages");
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwOpenKey(&key, KEY_READ, &oa);
    if (!NT_SUCCESS(status)) return;

    status = ZwQueryValueKey(key, &valueName, KeyValuePartialInformation,
                             buffer, sizeof(buffer), &fullLen);
    if (NT_SUCCESS(status) && info->Type == REG_MULTI_SZ && info->DataLength > 0)
    {
        p = (WCHAR*)info->Data;
        while ((UCHAR*)p < (UCHAR*)info->Data + info->DataLength &&
               *p != 0 && g_ExtraCount < C2H6O_EXTRA_MAX)
        {
            RtlStringCchCopyNW(g_Extra[g_ExtraCount], C2H6O_EXTRA_LEN, p, C2H6O_EXTRA_LEN - 1);
            g_ExtraCount++;
            {
                size_t chars = 0;
                if (!NT_SUCCESS(RtlStringCchLengthW(p, C2H6O_EXTRA_LEN, &chars))) break;
                p += chars + 1;
            }
        }
    }
    ZwClose(key);
}

static VOID C2H6OSetAttachedValue(VOID)
{
    UNICODE_STRING keyPath, valueName;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    ULONG value = (ULONG)g_Attached;

    RtlInitUnicodeString(&keyPath,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\C2H6ODiskGuard\\Parameters");
    RtlInitUnicodeString(&valueName, L"AttachedDisks");
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_SET_VALUE, &oa))) return;
    (void)ZwSetValueKey(key, &valueName, 0, REG_DWORD, &value, sizeof(value));
    ZwClose(key);
}

static NTSTATUS C2H6OAttachDisk(_In_ ULONG Index)
{
    WCHAR name[64];
    UNICODE_STRING deviceName;
    PFILE_OBJECT file = NULL;
    PDEVICE_OBJECT target = NULL;
    PDEVICE_OBJECT filter = NULL;
    PC2H6O_DISK_EXT ext;
    NTSTATUS status;

    if (g_Disks[Index].Used) return STATUS_SUCCESS;

    RtlStringCchPrintfW(name, RTL_NUMBER_OF(name), L"\\Device\\Harddisk%lu\\DR0", Index);
    RtlInitUnicodeString(&deviceName, name);

    status = IoGetDeviceObjectPointer(&deviceName, FILE_READ_ATTRIBUTES, &file, &target);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateDevice(g_Driver, sizeof(C2H6O_DISK_EXT), NULL,
                            FILE_DEVICE_DISK, FILE_DEVICE_DISK, FALSE, &filter);
    if (!NT_SUCCESS(status)) { ObDereferenceObject(file); return status; }

    ext = (PC2H6O_DISK_EXT)filter->DeviceExtension;
    RtlZeroMemory(ext, sizeof(*ext));
    ext->FilterDevice = filter;
    ext->TargetFile = file;
    ext->Index = Index;

    ext->LowerDevice = IoAttachDeviceToDeviceStack(filter, target);
    if (ext->LowerDevice == NULL) {
        IoDeleteDevice(filter);
        ObDereferenceObject(file);
        return STATUS_DEVICE_NOT_READY;
    }

    filter->Flags |= (target->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO));
    filter->Flags &= ~DO_DEVICE_INITIALIZING;
    filter->DeviceType = target->DeviceType;
    filter->Characteristics = target->Characteristics;
    filter->StackSize = target->StackSize + 1;
    filter->AlignmentRequirement = target->AlignmentRequirement;

    ext->Used = TRUE;
    InterlockedIncrement(&g_Attached);
    DbgPrint("C2H6O: disk guard attached to PhysicalDrive%lu\n", Index);
    return STATUS_SUCCESS;
}

static VOID C2H6OUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING linkName;
    ULONG i;

    for (i = 0; i < C2H6O_DISK_MAX; i++) {
        if (!g_Disks[i].Used) continue;
        IoDetachDevice(g_Disks[i].LowerDevice);
        IoDeleteDevice(g_Disks[i].FilterDevice);
        ObDereferenceObject(g_Disks[i].TargetFile);
        g_Disks[i].Used = FALSE;
        if (g_Attached > 0) InterlockedDecrement(&g_Attached);
    }

    RtlInitUnicodeString(&linkName, L"\\DosDevices\\C2H6ODiskGuard");
    IoDeleteSymbolicLink(&linkName);
    if (g_Control != NULL) IoDeleteDevice(g_Control);
    UNREFERENCED_PARAMETER(DriverObject);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING deviceName, linkName;
    NTSTATUS status;
    ULONG i;

    UNREFERENCED_PARAMETER(RegistryPath);
    g_Driver = DriverObject;

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        DriverObject->MajorFunction[i] = C2H6ODefault;

    DriverObject->MajorFunction[IRP_MJ_CREATE] = C2H6OCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = C2H6OClose;
    DriverObject->MajorFunction[IRP_MJ_WRITE] = C2H6OWrite;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = C2H6ODeviceControl;
    DriverObject->DriverUnload = C2H6OUnload;

    C2H6OReadAllowedImages();

    RtlInitUnicodeString(&deviceName, L"\\Device\\C2H6ODiskGuard");
    status = IoCreateDevice(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_UNKNOWN, FALSE, &g_Control);
    if (!NT_SUCCESS(status)) return status;

    RtlInitUnicodeString(&linkName, L"\\DosDevices\\C2H6ODiskGuard");
    status = IoCreateSymbolicLink(&linkName, &deviceName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_Control);
        g_Control = NULL;
        return status;
    }

    /* Attach synchronously: at System start the disk PDOs already exist, and
     * the installer starts this driver after boot for upgrades. Avoids an
     * unload-vs-thread race in a kernel driver. */
    for (i = 0; i < C2H6O_DISK_MAX; i++)
        (void)C2H6OAttachDisk(i);
    C2H6OSetAttachedValue();

    DbgPrint("C2H6O: disk guard loaded, attached=%ld\n", g_Attached);
    return STATUS_SUCCESS;
}
