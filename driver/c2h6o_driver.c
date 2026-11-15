/* c2h6o/driver/c2h6o_driver.c
 * Minifilter 骨架（**设计稿，不可加载**）。
 *
 * 三层事件的第 3 层：
 *   - _MSC_VER 分支：真实的 FltCreateCommunicationPort / FltSendMessage 调用（仅 Windows/WDK 可编）
 *   - 非 _MSC_VER 分支：用第 2 层的 Unix domain socket 通道模拟端口（见 c2h6o_port_sim.c）
 *
 * 安全声明：
 *   - 本文件不实现文件内容拦截、不修改 I/O、不做自我保护。
 *   - DriverEntry 仍**故意不调用** FltRegisterFilter / FltStartFiltering / C2H6OPortCreate，
 *     因此即便被误构建也不会成为"能挂上文件系统"的组件。
 *   - 端口函数只作为 Windows 侧实现的落点，接入与否由 Windows 工程师评审决定。
 */

#include "c2h6o_interface.h"

#ifdef _MSC_VER

/* ============================ Windows / WDK 分支 ============================ */
/* ⚠️ 本分支**只能在 Windows + VS/WDK 构建**：mingw-w64 8.0.0 不含 ntddk.h / fltKernel.h，
 *    在 Linux 侧不做语法检查，**交 Windows CI**（见 driver/build-windows.md）。
 *    禁止为了"让 Linux 编译过"去伪造 WDK 头——那只会把真实错误藏起来。 */
#include <ntddk.h>
#include <fltKernel.h>

#include "c2h6o_sha256.h"   /* 仅 PASSIVE/APC 可调用，见该头文件 IRQL 约束 */

/* 通信端口名（宽字符版）：契约头里的 C2H6O_PORT_NAME 是窄串（跨平台可读），
 * WDK 侧必须用 UNICODE_STRING，故在此派生一份，两者字面值必须一致。 */
#define C2H6O_PORT_NAME_W L"\\C2H6OEventPort"

/* 设计与 C2H6O.inf 的 AddReg 保持一致：321000 落在 FSFilter Anti-Virus 组。
 * 注意：该值未获微软正式分配，仅供开发/测试；发布前必须申请官方 altitude。 */
#define C2H6O_ALTITUDE L"321000"

static PFLT_FILTER g_filter = NULL;       /* 由 FltRegisterFilter 填充（当前故意未实现） */
static PFLT_PORT g_server_port = NULL;    /* 由 C2H6OPortCreate 填充 */

static c2h6o_stats g_stats = {0, 0, 0};

/* ---- 端口回调（骨架）----
 * FltCreateCommunicationPort 要求三个回调；此处给出符合 WDK 签名的最小实现，
 * 只在 DbgPrint 打点，不做任何数据面处理。 */
static NTSTATUS C2H6OConnect(_In_ PFLT_PORT ClientPort,
                             _In_opt_ PVOID ServerPortCookie,
                             _In_opt_ PVOID ConnectionContext,
                             _In_ ULONG SizeOfContext,
                             _Outptr_result_maybenull_ PVOID* ConnectionPortCookie) {
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ClientPort);
    if (ConnectionPortCookie != NULL) *ConnectionPortCookie = NULL;
    DbgPrint("[C2H6O] consumer connected\n");
    return STATUS_SUCCESS;
}

static VOID C2H6ODisconnect(_In_opt_ PVOID ConnectionCookie) {
    UNREFERENCED_PARAMETER(ConnectionCookie);
    DbgPrint("[C2H6O] consumer disconnected\n");
}

/* 端口消息回调：IRQL = PASSIVE_LEVEL（Filter Manager 保证）。
 * 这里只做参数校验/记录，绝不做 hash 或重活。 */
static NTSTATUS C2H6OMessage(_In_opt_ PVOID PortCookie,
                             _In_opt_ PVOID InputBuffer,
                             _In_ ULONG InputBufferLength,
                             _Out_opt_ PVOID OutputBuffer,
                             _In_ ULONG OutputBufferLength,
                             _Out_ PULONG ReturnOutputBufferLength) {
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferLength);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);
    if (ReturnOutputBufferLength != NULL) *ReturnOutputBufferLength = 0;
    return STATUS_SUCCESS;
}

/* 第 3 层：创建通信端口（真实调用）。
 * 注意：**未接入 DriverEntry**，见文件头安全声明。 */
NTSTATUS C2H6OPortCreate(VOID) {
    UNICODE_STRING port_name;
    OBJECT_ATTRIBUTES attrs;

    RtlInitUnicodeString(&port_name, C2H6O_PORT_NAME_W);
    InitializeObjectAttributes(&attrs, &port_name, OBJ_KERNEL_HANDLE, NULL, NULL);

    /* MaxConnections=1：单 consumer，避免多端读到不完整序列 */
    return FltCreateCommunicationPort(g_filter, &g_server_port, &attrs, NULL,
                                      C2H6OConnect, C2H6ODisconnect, C2H6OMessage,
                                      1);
}

/* 第 3 层：发送一条事件（真实调用）。
 * 超时 0 = 不等待：consumer 不在时立即失败由调用方决定丢弃/计数，
 * 不阻塞文件系统回调路径（minifilter 回调里阻塞是性能事故）。 */
static NTSTATUS C2H6OSendEvent(const C2H6OEvent* ev) {
    LARGE_INTEGER timeout;

    if (g_server_port == NULL) return STATUS_PORT_DISCONNECTED;
    if (ev == NULL) return STATUS_INVALID_PARAMETER;

    timeout.QuadPart = 0;
    return FltSendMessage(g_filter, &g_server_port, (PVOID)ev, sizeof(*ev), NULL, &timeout);
}

/* ==================== IRQL 分层：hash 计算只能在 PASSIVE_LEVEL ====================
 *
 * 规则（写死，评审时按此检查）：
 *   - 进程创建回调 PS_CREATE_NOTIFY_INFO：IRQL = PASSIVE_LEVEL，可直接读命令行并算 hash。
 *   - 文件 pre/post-operation 回调：IRQL 可能为 PASSIVE 到 DISPATCH_LEVEL；
 *     **禁止就地调用 c2h6o_sha256**（见 c2h6o_sha256.h 的 IRQL 约束），
 *     必须 ExQueueWorkItem 到 PASSIVE_LEVEL worker。
 *   - worker 里完成：算 hash → 填 command_line_hash → C2H6OSendEvent。
 *   - 队列必须有上限/丢弃计数（未实现的部分在 Windows 侧补 dropped_total）。
 */

typedef struct C2H6O_HASH_WORK_ITEM {
    WORK_ITEM WorkItem;
    C2H6OEvent Event;
    char CommandLine[C2H6O_CMD_LINE_MAX];
} C2H6O_HASH_WORK_ITEM;

static NTSTATUS C2H6OSendEvent(const C2H6OEvent* ev);   /* 定义在下，worker 需要 */

/* PASSIVE_LEVEL worker：这里才允许调用 c2h6o_sha256。
 * 栈峰值约 624 字节（GCC 实测；见 sha256.h，WDK 下需复测），不阻塞、不做文件 I/O。 */
static VOID C2H6OHashWorker(_In_opt_ PVOID Context) {
    C2H6O_HASH_WORK_ITEM* item = (C2H6O_HASH_WORK_ITEM*)Context;
    size_t len = 0;
    if (item == NULL) return;

    while (len + 1 < sizeof(item->CommandLine) && item->CommandLine[len] != '\0') ++len;
    c2h6o_sha256(item->CommandLine, len, item->Event.command_line_hash);
    (void)C2H6OSendEvent(&item->Event);
    ExFreePoolWithTag(item, 'H6C2');
}

/* 高 IRQL 回调只做"投递"：拷贝事件与命令行到非分页池，排队后立刻返回。
 * 返回 STATUS_INSUFFICIENT_RESOURCES 表示丢弃，调用方应计入 dropped_total。 */
NTSTATUS C2H6OQueueEventWithHash(_In_ const C2H6OEvent* ev,
                                 _In_ const char* command_line) {
    C2H6O_HASH_WORK_ITEM* item;
    if (ev == NULL || command_line == NULL) return STATUS_INVALID_PARAMETER;

    item = (C2H6O_HASH_WORK_ITEM*)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(*item), 'H6C2');
    if (item == NULL) return STATUS_INSUFFICIENT_RESOURCES;

    RtlZeroMemory(item, sizeof(*item));
    item->Event = *ev;
    {
        size_t i = 0;
        for (; i + 1 < sizeof(item->CommandLine) && command_line[i] != '\0'; ++i) {
            item->CommandLine[i] = command_line[i];
        }
        item->CommandLine[i] = '\0';
    }

    ExInitializeWorkItem(&item->WorkItem, C2H6OHashWorker, item);
    ExQueueWorkItem(&item->WorkItem, DelayedWorkQueue);
    return STATUS_SUCCESS;
}

/* 进程创建回调：IRQL = PASSIVE_LEVEL。
 * 示意：此处可直接读命令行（PEB）并计算 hash，无需 work item。
 * 当前为设计骨架：不注册、不采集，仅锁定 IRQL 契约。 */
VOID C2H6OProcessNotifyEx(_In_ PEPROCESS ParentId,
                         _In_ PEPROCESS ProcessId,
                         _In_opt_ PS_CREATE_NOTIFY_INFO CreateInfo) {
    UNREFERENCED_PARAMETER(ParentId);
    UNREFERENCED_PARAMETER(ProcessId);
    UNREFERENCED_PARAMETER(CreateInfo);
    /* PASSIVE_LEVEL：可安全调用 c2h6o_sha256（实际命令行来源需 Windows 侧实现）。 */
}

/* 文件 pre-operation：IRQL 可能高于 PASSIVE。
 * 禁止在此计算 hash；这里只把事件/命令行投递到 worker。 */
FLT_PREOP_CALLBACK_STATUS C2H6OPreWrite(_Inout_ PFLT_CALLBACK_DATA Data,
                                        _In_ PFLT_RELATED_OBJECTS FltObjects,
                                        _Outptr_result_maybenull_ PVOID* CompletionContext) {
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    if (CompletionContext != NULL) *CompletionContext = NULL;
    /* 示意：C2H6OQueueEventWithHash(&ev, command_line); */
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* 文件 post-operation：IRQL 同样可能高于 PASSIVE；不得就地算 hash。 */
FLT_POSTOP_CALLBACK_STATUS C2H6OPostWrite(_Inout_ PFLT_CALLBACK_DATA Data,
                                          _In_ PFLT_RELATED_OBJECTS FltObjects,
                                          _In_opt_ PVOID CompletionContext,
                                          _In_ FLT_POST_OPERATION_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* DriverEntry：骨架。
 * 注意：**故意不实现** FltRegisterFilter / FltStartFiltering / C2H6OPortCreate。
 * 这样即便被误构建，也不会成为"能挂上文件系统"的组件，避免设计稿被当产品用。 */
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject,
                     _In_ PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    /* TODO(Windows 侧实现)：
     *   1. FltRegisterFilter(g_filter) -> 取得 FilterHandle
     *   2. 注册 IRP_MJ_CREATE / IRP_MJ_WRITE / IRP_MJ_SET_INFORMATION 的元数据观察回调
     *   3. C2H6OPortCreate()
     *   4. FltStartFiltering
     *   5. DriverObject->DriverUnload = C2H6ODriverUnload
     * 顺序要求：端口必须在 FltStartFiltering 之前创建，否则用户态会先拿到"设备未就绪"。
     */
    DriverObject->DriverUnload = NULL;

    DbgPrint("[C2H6O] skeleton loaded: no filter registered (design stub)\n");
    return STATUS_SUCCESS;
}

#else  /* 非 Windows 构建：设计桩，可在 Linux 做契约级检查 */

/* ============================== Linux 设计桩 ============================== */
/* 目的 1：让 c2h6o_interface.h 被真实 include 一次，暴露类型/枚举/宏的语法问题。
 * 目的 2：证明第 3 层在 Linux 上可退化为第 2 层通道（真正的发送实现在 c2h6o_port_sim.c）。
 * 不做任何内核级调用。 */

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

    /* 触碰字段以确保契约头字段名/类型可被编译期校验。 */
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
