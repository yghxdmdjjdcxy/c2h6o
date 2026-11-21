/* c2h6o/driver/c2h6o_driver.c
 * Blocking-capable minifilter MVP.
 *
 * Scope of this file:
 *   - register a real minifilter and attach to volumes;
 *   - observe IRP_MJ_CREATE / IRP_MJ_WRITE / IRP_MJ_SET_INFORMATION;
 *   - emit fixed-size C2H6OEvent records over the minifilter communication port
 *     \C2H6OEventPort;
 *   - in BLOCK mode, gate FILE_EXECUTE creates for protected user paths;
 *   - accept user-mode verdicts (allow/deny/revoke/clear) over the same port.
 *
 * The Linux branch remains a design stub so the shared contract headers can
 * still be compiled and layout-tested without WDK headers.
 */

#include "c2h6o_interface.h"
#include "c2h6o_control.h"

#ifdef _MSC_VER

/* ============================ Windows / WDK branch ============================ */
#include <fltKernel.h>
#include <ntstrsafe.h>

#define C2H6O_PORT_NAME_W L"\\C2H6OEventPort"
#define C2H6O_ALTITUDE L"321000"
#define C2H6O_POOL_TAG 'H6C2'
#define C2H6O_PATH_CACHE_MAX 256

static PFLT_FILTER g_filter = NULL;
static PFLT_PORT g_server_port = NULL;
/* FltSendMessage must use the per-connection client port returned by the
 * connect callback, not the server port returned by FltCreateCommunicationPort.
 * Passing the server port is a documented-in-practice FltMgr bugcheck. */
static PFLT_PORT g_client_port = NULL;
static LARGE_INTEGER g_start_time;
static volatile LONG64 g_seq = 0;
static volatile LONG64 g_emitted = 0;
static volatile LONG64 g_dropped = 0;
static volatile LONG g_connected = 0;
static volatile LONG g_mode = C2H6O_MODE_AUDIT;

/* Path-only allow cache. Hash matching is intentionally left to user mode for
 * this MVP; service revokes the path when it observes a write/setinfo. */
typedef struct {
    char path[C2H6O_OBJECT_MAX];
} C2H6O_PATH_ENTRY;

static C2H6O_PATH_ENTRY* g_allow_paths = NULL;
static ULONG g_allow_count = 0;
static EX_PUSH_LOCK g_cache_lock;

static NTSTATUS C2H6OSendEvent(_In_ const C2H6OEvent* ev);

/* ------------------------------------------------------------------ helpers */

static ULONG C2H6OAsciiLen(_In_ const char* text) {
    ULONG len = 0;
    if (text == NULL) {
        return 0;
    }
    while (text[len] != '\0') {
        ++len;
    }
    return len;
}

static BOOLEAN C2H6OAsciiEqualNoCase(_In_ const char* a, _In_ const char* b) {
    if (a == NULL || b == NULL) {
        return FALSE;
    }
    while (*a != '\0' && *b != '\0') {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) {
            return FALSE;
        }
        ++a;
        ++b;
    }
    return (*a == '\0' && *b == '\0');
}

static BOOLEAN C2H6OContainsNoCase(_In_ const char* haystack, _In_ const char* needle) {
    ULONG hlen;
    ULONG nlen;

    if (haystack == NULL || needle == NULL) {
        return FALSE;
    }
    hlen = C2H6OAsciiLen(haystack);
    nlen = C2H6OAsciiLen(needle);
    if (nlen == 0 || hlen < nlen) {
        return FALSE;
    }
    for (ULONG i = 0; i + nlen <= hlen; ++i) {
        BOOLEAN match = TRUE;
        for (ULONG j = 0; j < nlen; ++j) {
            char ca = haystack[i + j];
            char cb = needle[j];
            if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
            if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
            if (ca != cb) {
                match = FALSE;
                break;
            }
        }
        if (match) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN C2H6OEndsWithNoCase(_In_ const char* text, _In_ const char* suffix) {
    ULONG tlen;
    ULONG slen;

    if (text == NULL || suffix == NULL) {
        return FALSE;
    }
    tlen = C2H6OAsciiLen(text);
    slen = C2H6OAsciiLen(suffix);
    if (slen == 0 || tlen < slen) {
        return FALSE;
    }
    return C2H6OAsciiEqualNoCase(text + tlen - slen, suffix);
}

static BOOLEAN C2H6OIsExecutablePath(_In_ const char* path) {
    return C2H6OEndsWithNoCase(path, ".exe") ||
           C2H6OEndsWithNoCase(path, ".scr") ||
           C2H6OEndsWithNoCase(path, ".com") ||
           C2H6OEndsWithNoCase(path, ".pif");
}

static BOOLEAN C2H6OIsProtectedPath(_In_ const char* path) {
    if (path == NULL || path[0] == '\0') {
        return FALSE;
    }

    /* Never gate the security product's own files or the sandbox staging area. */
    if (C2H6OContainsNoCase(path, "\\C2H6O\\") ||
        C2H6OContainsNoCase(path, "\\Sandbox\\")) {
        return FALSE;
    }

    /* First release: user-writable launch locations only. System directories
     * and Program Files stay out of scope to avoid boot/update regressions. */
    if (C2H6OContainsNoCase(path, "\\Users\\")) {
        return C2H6OContainsNoCase(path, "\\Desktop\\") ||
               C2H6OContainsNoCase(path, "\\Downloads\\") ||
               C2H6OContainsNoCase(path, "\\Temp\\") ||
               C2H6OContainsNoCase(path, "\\AppData\\Local\\Temp\\");
    }
    if (C2H6OContainsNoCase(path, "\\Windows\\Temp\\")) {
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN C2H6OIsExecuteCreate(_In_ PFLT_CALLBACK_DATA Data) {
    if (Data == NULL || Data->Iopb == NULL) {
        return FALSE;
    }
    if (Data->Iopb->Parameters.Create.SecurityContext != NULL &&
        (Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess & FILE_EXECUTE) != 0) {
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN C2H6OCacheContains(_In_ const char* path) {
    BOOLEAN found = FALSE;

    if (path == NULL || g_allow_paths == NULL) {
        return FALSE;
    }

    FltAcquirePushLockShared(&g_cache_lock);
    for (ULONG i = 0; i < g_allow_count; ++i) {
        if (C2H6OAsciiEqualNoCase(g_allow_paths[i].path, path)) {
            found = TRUE;
            break;
        }
    }
    FltReleasePushLock(&g_cache_lock);
    return found;
}

static VOID C2H6OCacheClear(VOID) {
    FltAcquirePushLockExclusive(&g_cache_lock);
    g_allow_count = 0;
    FltReleasePushLock(&g_cache_lock);
}

static VOID C2H6OCacheAllow(_In_ const char* path) {
    if (path == NULL || path[0] == '\0' || g_allow_paths == NULL) {
        return;
    }

    FltAcquirePushLockExclusive(&g_cache_lock);
    for (ULONG i = 0; i < g_allow_count; ++i) {
        if (C2H6OAsciiEqualNoCase(g_allow_paths[i].path, path)) {
            FltReleasePushLock(&g_cache_lock);
            return;
        }
    }
    if (g_allow_count >= C2H6O_PATH_CACHE_MAX) {
        /* Simple FIFO eviction: move entries down and drop the oldest. */
        RtlMoveMemory(&g_allow_paths[0], &g_allow_paths[1],
                      sizeof(C2H6O_PATH_ENTRY) * (C2H6O_PATH_CACHE_MAX - 1));
        g_allow_count = C2H6O_PATH_CACHE_MAX - 1;
    }
    RtlStringCchCopyA(g_allow_paths[g_allow_count].path, C2H6O_OBJECT_MAX, path);
    ++g_allow_count;
    FltReleasePushLock(&g_cache_lock);
}

static VOID C2H6OCacheRevoke(_In_ const char* path) {
    if (path == NULL || g_allow_paths == NULL) {
        return;
    }

    FltAcquirePushLockExclusive(&g_cache_lock);
    for (ULONG i = 0; i < g_allow_count; ++i) {
        if (C2H6OAsciiEqualNoCase(g_allow_paths[i].path, path)) {
            if (i + 1 < g_allow_count) {
                RtlMoveMemory(&g_allow_paths[i], &g_allow_paths[i + 1],
                              sizeof(C2H6O_PATH_ENTRY) * (g_allow_count - i - 1));
            }
            --g_allow_count;
            break;
        }
    }
    FltReleasePushLock(&g_cache_lock);
}

static VOID C2H6OWideToUtf8(_In_reads_(source_chars) const WCHAR* source,
                            _In_ ULONG source_chars,
                            _Out_writes_(dest_bytes) char* dest,
                            _In_ ULONG dest_bytes) {
    ULONG out = 0;

    if (dest == NULL || dest_bytes == 0) {
        return;
    }

    for (ULONG i = 0; i < source_chars && out + 4 < dest_bytes; ++i) {
        ULONG code_point = (ULONG)source[i];

        if (code_point >= 0xD800 && code_point <= 0xDBFF && i + 1 < source_chars) {
            ULONG low = (ULONG)source[i + 1];
            if (low >= 0xDC00 && low <= 0xDFFF) {
                code_point = 0x10000u + ((code_point - 0xD800u) << 10) + (low - 0xDC00u);
                ++i;
            } else {
                code_point = 0xFFFDu;
            }
        } else if (code_point >= 0xDC00 && code_point <= 0xDFFF) {
            code_point = 0xFFFDu;
        }

        if (code_point < 0x80u) {
            dest[out++] = (char)code_point;
        } else if (code_point < 0x800u) {
            dest[out++] = (char)(0xC0u | (code_point >> 6));
            dest[out++] = (char)(0x80u | (code_point & 0x3Fu));
        } else if (code_point < 0x10000u) {
            dest[out++] = (char)(0xE0u | (code_point >> 12));
            dest[out++] = (char)(0x80u | ((code_point >> 6) & 0x3Fu));
            dest[out++] = (char)(0x80u | (code_point & 0x3Fu));
        } else {
            dest[out++] = (char)(0xF0u | (code_point >> 18));
            dest[out++] = (char)(0x80u | ((code_point >> 12) & 0x3Fu));
            dest[out++] = (char)(0x80u | ((code_point >> 6) & 0x3Fu));
            dest[out++] = (char)(0x80u | (code_point & 0x3Fu));
        }
    }

    dest[out] = '\0';
}

static VOID C2H6OCopyProcessSubject(_Out_writes_(C2H6O_SUBJECT_MAX) char* subject) {
    PEPROCESS process = PsGetCurrentProcess();
    PUNICODE_STRING image_path = NULL;

    if (subject == NULL) {
        return;
    }
    subject[0] = '\0';

    /* SeLocateProcessImageName requires PASSIVE_LEVEL. The file callbacks
     * below are only observed at PASSIVE/APC, and the guard keeps this helper
     * safe if a future callback is added at higher IRQL. */
    if (KeGetCurrentIrql() == PASSIVE_LEVEL &&
        NT_SUCCESS(SeLocateProcessImageName(process, &image_path)) &&
        image_path != NULL && image_path->Buffer != NULL) {
        ULONG chars = image_path->Length / sizeof(WCHAR);
        ULONG start = 0;
        for (ULONG i = 0; i < chars; ++i) {
            if (image_path->Buffer[i] == L'\\' || image_path->Buffer[i] == L'/') {
                start = i + 1;
            }
        }
        if (start < chars) {
            C2H6OWideToUtf8(image_path->Buffer + start, chars - start,
                            subject, C2H6O_SUBJECT_MAX);
        }
        ExFreePool(image_path);
    }
}

static VOID C2H6OFillBaseEvent(_Out_ C2H6OEvent* ev,
                               _In_ ULONG kind,
                               _In_ ULONG flags) {
    LARGE_INTEGER now;

    RtlZeroMemory(ev, sizeof(*ev));
    ev->magic = C2H6O_EVENT_MAGIC;
    ev->version = (uint16_t)C2H6O_EVENT_VERSION;
    ev->size_bytes = (uint16_t)C2H6O_EVENT_SIZE;
    ev->kind = kind;
    ev->flags = flags;
    ev->seq = (uint64_t)InterlockedIncrement64(&g_seq);
    KeQuerySystemTime(&now);
    ev->timestamp_100ns = (uint64_t)(now.QuadPart - g_start_time.QuadPart);
    ev->pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ev->ppid = 0;
    C2H6OCopyProcessSubject(ev->subject);
}

static VOID C2H6OFillObjectPath(_Inout_ PFLT_CALLBACK_DATA Data,
                                _Out_writes_(C2H6O_OBJECT_MAX) char* object) {
    PFLT_FILE_NAME_INFORMATION name_info = NULL;

    if (object == NULL) {
        return;
    }
    object[0] = '\0';

    if (!NT_SUCCESS(FltGetFileNameInformation(
            Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &name_info)) || name_info == NULL) {
        return;
    }

    if (NT_SUCCESS(FltParseFileNameInformation(name_info)) &&
        name_info->Name.Buffer != NULL && name_info->Name.Length > 0) {
        C2H6OWideToUtf8(name_info->Name.Buffer,
                        name_info->Name.Length / sizeof(WCHAR),
                        object, C2H6O_OBJECT_MAX);
    }

    FltReleaseFileNameInformation(name_info);
}

static NTSTATUS C2H6OEmit(_Inout_ PFLT_CALLBACK_DATA Data,
                          _In_ ULONG kind,
                          _In_ ULONG flags) {
    C2H6OEvent* ev = NULL;

    /* FltGetFileNameInformation and FltSendMessage are limited to <= APC_LEVEL.
     * The MVP is observation-only; dropping an event is preferable to a
     * blocking or illegal callback. */
    if (KeGetCurrentIrql() > APC_LEVEL) {
        InterlockedIncrement64(&g_dropped);
        return STATUS_INVALID_DEVICE_STATE;
    }

    ev = (C2H6OEvent*)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*ev),
                                            C2H6O_POOL_TAG);
    if (ev == NULL) {
        InterlockedIncrement64(&g_dropped);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    C2H6OFillBaseEvent(ev, kind, flags);
    C2H6OFillObjectPath(Data, ev->object);
    if (ev->object[0] == '\0') {
        RtlStringCchCopyA(ev->object, C2H6O_OBJECT_MAX, "<unknown>");
    }

    (void)C2H6OSendEvent(ev);
    ExFreePoolWithTag(ev, C2H6O_POOL_TAG);
    return STATUS_SUCCESS;
}

static BOOLEAN C2H6OShouldObserve(_In_ PFLT_CALLBACK_DATA Data) {
    if (Data == NULL) {
        return FALSE;
    }
    if (Data->RequestorMode == KernelMode) {
        return FALSE;
    }
    if (KeGetCurrentIrql() > APC_LEVEL) {
        InterlockedIncrement64(&g_dropped);
        return FALSE;
    }
    return TRUE;
}

/* ------------------------------------------------------------------ callbacks */

FLT_PREOP_CALLBACK_STATUS C2H6OPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                         _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                         _Outptr_result_maybenull_ PVOID* CompletionContext) {
    C2H6OEvent* ev = NULL;
    ULONG flags = C2H6O_FLAG_FILE_CREATE;
    BOOLEAN block = FALSE;

    UNREFERENCED_PARAMETER(FltObjects);
    if (CompletionContext != NULL) {
        *CompletionContext = NULL;
    }
    if (!C2H6OShouldObserve(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Non-execute creates stay on the observation path. Only FILE_EXECUTE
     * creates are eligible for the execution gate. */
    if (C2H6OIsExecuteCreate(Data)) {
        flags |= C2H6O_FLAG_FILE_EXECUTE;
    }

    if (KeGetCurrentIrql() > APC_LEVEL) {
        InterlockedIncrement64(&g_dropped);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ev = (C2H6OEvent*)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*ev),
                                            C2H6O_POOL_TAG);
    if (ev == NULL) {
        InterlockedIncrement64(&g_dropped);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    C2H6OFillBaseEvent(ev, C2H6O_KIND_FILE_WRITE, flags);
    C2H6OFillObjectPath(Data, ev->object);
    if (ev->object[0] == '\0') {
        RtlStringCchCopyA(ev->object, C2H6O_OBJECT_MAX, "<unknown>");
    }

    /* Execution gate: only in BLOCK mode, only when a policy consumer is
     * connected (fail-open if the service dies), only for protected user
     * paths, and only when the exact path has no allow verdict. */
    if ((flags & C2H6O_FLAG_FILE_EXECUTE) != 0 &&
        InterlockedCompareExchange(&g_mode, 0, 0) == C2H6O_MODE_BLOCK &&
        InterlockedCompareExchange(&g_connected, 0, 0) != 0 &&
        C2H6OIsExecutablePath(ev->object) &&
        C2H6OIsProtectedPath(ev->object) &&
        !C2H6OCacheContains(ev->object)) {
        block = TRUE;
        ev->flags |= C2H6O_FLAG_FILE_BLOCKED;
    }

    (void)C2H6OSendEvent(ev);
    ExFreePoolWithTag(ev, C2H6O_POOL_TAG);

    if (block) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS C2H6OPreWrite(_Inout_ PFLT_CALLBACK_DATA Data,
                                        _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                        _Outptr_result_maybenull_ PVOID* CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    if (CompletionContext != NULL) {
        *CompletionContext = NULL;
    }
    if (!C2H6OShouldObserve(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Paging and no-cache writes are the noisy, high-volume path. */
    if ((Data->Iopb->IrpFlags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO | IRP_NOCACHE)) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->Parameters.Write.Length == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    (void)C2H6OEmit(Data, C2H6O_KIND_FILE_WRITE, 0);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS C2H6OPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data,
                                                 _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                 _Outptr_result_maybenull_ PVOID* CompletionContext) {
    FILE_INFORMATION_CLASS info_class;

    UNREFERENCED_PARAMETER(FltObjects);
    if (CompletionContext != NULL) {
        *CompletionContext = NULL;
    }
    if (!C2H6OShouldObserve(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    info_class = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (info_class == FileDispositionInformation) {
        (void)C2H6OEmit(Data, C2H6O_KIND_FILE_DELETE,
                        C2H6O_FLAG_FILE_SETINFO);
    } else if (info_class == FileRenameInformation ||
               info_class == FileRenameInformationEx) {
        (void)C2H6OEmit(Data, C2H6O_KIND_FILE_WRITE,
                        C2H6O_FLAG_FILE_SETINFO | C2H6O_FLAG_FILE_RENAME);
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS C2H6OConnect(_In_ PFLT_PORT ClientPort,
                             _In_opt_ PVOID ServerPortCookie,
                             _In_opt_ PVOID ConnectionContext,
                             _In_ ULONG SizeOfContext,
                             _Outptr_result_maybenull_ PVOID* ConnectionPortCookie) {
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);

    if (ConnectionPortCookie != NULL) {
        *ConnectionPortCookie = (PVOID)(ULONG_PTR)1;
    }
    InterlockedExchangePointer((PVOID volatile*)&g_client_port, (PVOID)ClientPort);
    InterlockedExchange(&g_connected, 1);
    DbgPrint("[C2H6O] consumer connected client_port=%p\n", ClientPort);
    return STATUS_SUCCESS;
}

static VOID C2H6ODisconnect(_In_opt_ PVOID ConnectionCookie) {
    PFLT_PORT client_port;

    UNREFERENCED_PARAMETER(ConnectionCookie);
    client_port = (PFLT_PORT)InterlockedExchangePointer(
        (PVOID volatile*)&g_client_port, NULL);
    InterlockedExchange(&g_connected, 0);
    if (client_port != NULL && g_filter != NULL) {
        FltCloseClientPort(g_filter, &client_port);
    }
    DbgPrint("[C2H6O] consumer disconnected\n");
}

static NTSTATUS C2H6OMessage(_In_opt_ PVOID PortCookie,
                             _In_opt_ PVOID InputBuffer,
                             _In_ ULONG InputBufferLength,
                             _Out_opt_ PVOID OutputBuffer,
                             _In_ ULONG OutputBufferLength,
                             _Out_ PULONG ReturnOutputBufferLength) {
    C2H6OControlMessage msg;
    char path[C2H6O_OBJECT_MAX];

    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);

    if (ReturnOutputBufferLength != NULL) {
        *ReturnOutputBufferLength = 0;
    }

    /* Zero-length probe from the consumer: prove the port is alive. */
    if (InputBuffer == NULL && InputBufferLength == 0) {
        return STATUS_SUCCESS;
    }
    if (InputBuffer == NULL || InputBufferLength < sizeof(C2H6OControlMessage)) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(&msg, sizeof(msg));
    RtlCopyMemory(&msg, InputBuffer, sizeof(msg));
    if (msg.magic != C2H6O_CONTROL_MAGIC ||
        msg.version != C2H6O_CONTROL_VERSION ||
        msg.size_bytes != C2H6O_CONTROL_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }

    /* The wire path must be NUL-terminated; truncate defensively. */
    msg.path[C2H6O_CONTROL_PATH_MAX - 1] = '\0';
    RtlStringCchCopyA(path, C2H6O_OBJECT_MAX, msg.path);

    switch (msg.command) {
        case C2H6O_CONTROL_PING:
            return STATUS_SUCCESS;

        case C2H6O_CONTROL_SET_MODE:
            if (msg.mode != C2H6O_MODE_AUDIT && msg.mode != C2H6O_MODE_BLOCK) {
                return STATUS_INVALID_PARAMETER;
            }
            InterlockedExchange(&g_mode, (LONG)msg.mode);
            DbgPrint("[C2H6O] policy mode=%lu\n", (ULONG)msg.mode);
            return STATUS_SUCCESS;

        case C2H6O_CONTROL_ALLOW_PATH:
            C2H6OCacheAllow(path);
            DbgPrint("[C2H6O] allow path=%s\n", path);
            return STATUS_SUCCESS;

        case C2H6O_CONTROL_DENY_PATH:
        case C2H6O_CONTROL_REVOKE_PATH:
            C2H6OCacheRevoke(path);
            DbgPrint("[C2H6O] revoke path=%s\n", path);
            return STATUS_SUCCESS;

        case C2H6O_CONTROL_CLEAR:
            C2H6OCacheClear();
            DbgPrint("[C2H6O] policy cache cleared\n");
            return STATUS_SUCCESS;

        default:
            return STATUS_INVALID_PARAMETER;
    }
}

static NTSTATUS C2H6OInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                   _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                                   _In_ DEVICE_TYPE VolumeDeviceType,
                                   _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);
    return STATUS_SUCCESS;
}

static NTSTATUS C2H6OInstanceQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                           _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

static VOID C2H6OInstanceTeardownStart(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                       _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
}

static VOID C2H6OInstanceTeardownComplete(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                          _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
}

static NTSTATUS C2H6ODriverUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);

    InterlockedExchangePointer((PVOID volatile*)&g_client_port, NULL);
    InterlockedExchange(&g_connected, 0);
    if (g_server_port != NULL) {
        FltCloseCommunicationPort(g_server_port);
        g_server_port = NULL;
    }
    if (g_filter != NULL) {
        FltUnregisterFilter(g_filter);
        g_filter = NULL;
    }
    if (g_allow_paths != NULL) {
        ExFreePoolWithTag(g_allow_paths, C2H6O_POOL_TAG);
        g_allow_paths = NULL;
    }
    g_allow_count = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS C2H6OSendEvent(_In_ const C2H6OEvent* ev) {
    LARGE_INTEGER timeout;
    NTSTATUS status;
    PFLT_PORT client_port;

    if (ev == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    client_port = (PFLT_PORT)InterlockedCompareExchangePointer(
        (PVOID volatile*)&g_client_port, NULL, NULL);
    if (client_port == NULL || g_filter == NULL) {
        InterlockedIncrement64(&g_dropped);
        return STATUS_PORT_DISCONNECTED;
    }

    timeout.QuadPart = 0;
    status = FltSendMessage(g_filter, &client_port, (PVOID)ev,
                            sizeof(*ev), NULL, NULL, &timeout);
    if (NT_SUCCESS(status)) {
        InterlockedIncrement64(&g_emitted);
    } else {
        InterlockedIncrement64(&g_dropped);
    }
    return status;
}

static NTSTATUS C2H6OPortCreate(VOID) {
    UNICODE_STRING port_name;
    OBJECT_ATTRIBUTES attrs;
    PSECURITY_DESCRIPTOR sd = NULL;
    NTSTATUS status;

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&port_name, C2H6O_PORT_NAME_W);
    InitializeObjectAttributes(&attrs, &port_name,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                               NULL, sd);

    status = FltCreateCommunicationPort(g_filter, &g_server_port, &attrs, NULL,
                                        C2H6OConnect, C2H6ODisconnect,
                                        C2H6OMessage, 1);
    FltFreeSecurityDescriptor(sd);
    return status;
}

static const FLT_OPERATION_REGISTRATION g_callbacks[] = {
    { IRP_MJ_CREATE, 0, C2H6OPreCreate, NULL },
    { IRP_MJ_WRITE, 0, C2H6OPreWrite, NULL },
    { IRP_MJ_SET_INFORMATION, 0, C2H6OPreSetInformation, NULL },
    { IRP_MJ_OPERATION_END }
};

static FLT_REGISTRATION g_registration;

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject,
                     _In_ PUNICODE_STRING RegistryPath) {
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    DriverObject->DriverUnload = NULL;

    KeQuerySystemTime(&g_start_time);
    g_filter = NULL;
    g_server_port = NULL;
    g_client_port = NULL;
    g_seq = 0;
    g_emitted = 0;
    g_dropped = 0;
    g_connected = 0;
    g_mode = C2H6O_MODE_AUDIT;
    g_allow_count = 0;
    ExInitializePushLock(&g_cache_lock);

    g_allow_paths = (C2H6O_PATH_ENTRY*)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(C2H6O_PATH_ENTRY) * C2H6O_PATH_CACHE_MAX,
        C2H6O_POOL_TAG);
    if (g_allow_paths == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_allow_paths,
                  sizeof(C2H6O_PATH_ENTRY) * C2H6O_PATH_CACHE_MAX);

    RtlZeroMemory(&g_registration, sizeof(g_registration));
    g_registration.Size = sizeof(FLT_REGISTRATION);
    g_registration.Version = FLT_REGISTRATION_VERSION;
    g_registration.OperationRegistration = g_callbacks;
    g_registration.FilterUnloadCallback = C2H6ODriverUnload;
    g_registration.InstanceSetupCallback = C2H6OInstanceSetup;
    g_registration.InstanceQueryTeardownCallback = C2H6OInstanceQueryTeardown;
    g_registration.InstanceTeardownStartCallback = C2H6OInstanceTeardownStart;
    g_registration.InstanceTeardownCompleteCallback = C2H6OInstanceTeardownComplete;

    status = FltRegisterFilter(DriverObject, &g_registration, &g_filter);
    if (!NT_SUCCESS(status)) {
        g_filter = NULL;
        ExFreePoolWithTag(g_allow_paths, C2H6O_POOL_TAG);
        g_allow_paths = NULL;
        return status;
    }

    /* Port must exist before filtering starts so a consumer can connect
     * immediately without seeing a transient "not found". */
    status = C2H6OPortCreate();
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_filter);
        g_filter = NULL;
        ExFreePoolWithTag(g_allow_paths, C2H6O_POOL_TAG);
        g_allow_paths = NULL;
        return status;
    }

    status = FltStartFiltering(g_filter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(g_server_port);
        g_server_port = NULL;
        FltUnregisterFilter(g_filter);
        g_filter = NULL;
        ExFreePoolWithTag(g_allow_paths, C2H6O_POOL_TAG);
        g_allow_paths = NULL;
        return status;
    }

    DbgPrint("[C2H6O] blocking-capable minifilter started (altitude %S, mode=audit)\n",
             C2H6O_ALTITUDE);
    return STATUS_SUCCESS;
}

#else  /* non-Windows: design stub, no kernel calls */

#include "c2h6o_port_sim.h"

int c2h6o_driver_design_stub(void) {
    c2h6o_event ev = {0};
    c2h6o_stats st = {0};
    c2h6o_consumer_vtable vt = {0};

    ev.magic = C2H6O_EVENT_MAGIC;
    ev.version = (uint16_t)C2H6O_EVENT_VERSION;
    ev.size_bytes = (uint16_t)C2H6O_EVENT_SIZE;
    ev.kind = (uint32_t)C2H6O_EV_FILE_WRITE;
    ev.flags = 0;
    st.ring_capacity = 4096;
    vt.ctx = (void*)0;

    (void)ev.seq;
    (void)st.dropped_total;
    (void)vt.drain;
    (void)C2H6O_PORT_NAME;
    (void)c2h6o_sim_connect;
    (void)c2h6o_sim_send;
    (void)c2h6o_sim_close;
    return 0;
}

#endif /* _MSC_VER */
