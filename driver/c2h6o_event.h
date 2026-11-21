/* c2h6o/driver/c2h6o_event.h
 *
 * 事件通道协议头：内核 → 用户态的**定长二进制记录**。双端 ABI 契约。
 *
 * 版本演进：
 *   v1（历史/调试回放兼容）：624 字节，无命令行摘要。
 *   v2（当前生产协议）    ：912 字节 = v1 全部字段 + command_line_digest[256]
 *                           + command_line_hash[32]（全文 SHA-256）。
 *   兼容规则：v1 记录是 v2 布局的**严格前缀**（前 624 字节同构），因此
 *     - v2 consumer 可解析 v1 记录（命令行视为空、CMD_TRUNCATED=false）；
 *     - v1 consumer 必须**显式拒绝** v2 记录（不得按 624 字节硬切）。
 *
 * 约束：
 *   - 纯 POD，无指针、无变长成员；可整块 memcpy 到用户态。
 *   - 所有整型显式位宽；不含平台相关的 long / size_t。
 *   - 本头不 include 任何 WDK / Windows 头，Linux 与 Windows 均可编译。
 *   - 布局由下方 static_assert 强制，编译期失败，不靠运行时祈祷。
 */

#ifndef C2H6O_EVENT_H
#define C2H6O_EVENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ 常量 */
/* magic 取 'C''2''H''6' 的 ASCII 小端序，肉眼可辨，便于抓包确认边界 */
#define C2H6O_EVENT_MAGIC 0x43324836u

#define C2H6O_EVENT_VERSION_V1 1u
#define C2H6O_EVENT_VERSION_V2 2u
#define C2H6O_EVENT_VERSION C2H6O_EVENT_VERSION_V2 /* 生产协议版本 */

#define C2H6O_SUBJECT_MAX 64u
#define C2H6O_OBJECT_MAX 520u
#define C2H6O_CMD_LINE_MAX 256u   /* v2：命令行摘要字段长度（含 NUL） */
#define C2H6O_CMD_HASH_SIZE 32u   /* v2：全文 SHA-256，定长 32 字节 */

/* v1 = 4+2+2+4+4+8+8+4+4+64+520 = 624
 * v2 = v1 + 256 + 32            = 912 */
#define C2H6O_EVENT_SIZE_V1 624u
#define C2H6O_EVENT_SIZE_V2 912u
#define C2H6O_EVENT_SIZE C2H6O_EVENT_SIZE_V2

/* flags 位定义（未用位必须置 0，供未来扩展） */
#define C2H6O_FLAG_UNSIGNED_IMAGE 0x00000001u /* bit0：映像未签名（仅标记，不验签） */
#define C2H6O_FLAG_CMD_TRUNCATED  0x00000002u /* bit1：command_line_digest 已被截断 */
/* 以下事件语义位由驱动/观察器共用；新增位必须保持旧 consumer 可忽略。 */
#define C2H6O_FLAG_FILE_CREATE    0x00000010u /* bit4：CREATE 事件 */
#define C2H6O_FLAG_FILE_SETINFO   0x00000020u /* bit5：SET_INFORMATION 事件 */
#define C2H6O_FLAG_FILE_RENAME    0x00000040u /* bit6：rename 子类型 */
#define C2H6O_FLAG_FILE_EXECUTE   0x00000080u /* bit7：请求了 FILE_EXECUTE */
#define C2H6O_FLAG_FILE_BLOCKED   0x00000100u /* bit8：执行门禁已拒绝本次 CREATE */

/* -------------------------------------------------------------- 事件类型 */
typedef enum C2H6OEventKind {
    C2H6O_KIND_PROCESS_START  = 0,
    C2H6O_KIND_PROCESS_EXIT   = 1,
    C2H6O_KIND_FILE_WRITE     = 2,
    C2H6O_KIND_FILE_DELETE    = 3,
    C2H6O_KIND_REGISTRY_WRITE = 4,
    C2H6O_KIND_NETWORK_CONNECT = 5,
    C2H6O_KIND_IMAGE_LOAD     = 6,
    C2H6O_KIND_PRIVILEGE_CHANGE = 7,
    C2H6O_KIND_SERVICE_INSTALL = 8,
    C2H6O_KIND_UNKNOWN        = 9,
    C2H6O_KIND_MAX            = C2H6O_KIND_UNKNOWN /* 有效取值上界（含） */
} C2H6OEventKind;

/* ---------------------------------------------------------------- 记录体 */
#pragma pack(push, 8)
typedef struct C2H6OEvent {
    uint32_t magic;          /* C2H6O_EVENT_MAGIC                       */
    uint16_t version;        /* 1 或 2；写出时必须与 size_bytes 匹配     */
    uint16_t size_bytes;     /* 本记录长度：624(v1) / 912(v2)            */
    uint32_t kind;           /* C2H6OEventKind                          */
    uint32_t flags;          /* C2H6O_FLAG_*                             */
    uint64_t seq;            /* 单调递增序号（用于丢包/乱序检测）        */
    uint64_t timestamp_100ns;/* 采集起点起的 100ns 计数（不依赖墙钟）     */
    uint32_t pid;
    uint32_t ppid;
    char     subject[C2H6O_SUBJECT_MAX]; /* NUL 结尾，超长截断              */
    char     object[C2H6O_OBJECT_MAX];   /* NUL 结尾，超长截断              */
    /* ---- 以下为 v2 新增；v1 记录到此为止（前缀同构） ---- */
    char     command_line_digest[C2H6O_CMD_LINE_MAX]; /* 截断后的命令行（UTF-8） */
    /* 全文 SHA-256：即使 digest 截断，也能靠它做跨事件关联/去重。
     * 由采集方（Windows 内核分支）计算；未截断时同样保留。 */
    unsigned char command_line_hash[C2H6O_CMD_HASH_SIZE];
} C2H6OEvent;
#pragma pack(pop)

/* ----------------------------------------------------- 编译期断言机制 */
#if defined(__cplusplus)
#define C2H6O_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#elif defined(_MSC_VER)
/* MSVC 的 C 编译器历史上不保证 _Static_assert；用负长数组强制 */
#define C2H6O_SA_CAT_(a, b) a##b
#define C2H6O_SA_CAT(a, b) C2H6O_SA_CAT_(a, b)
#define C2H6O_STATIC_ASSERT(cond, msg) \
    typedef char C2H6O_SA_CAT(c2h6o_static_assert_, __LINE__)[(cond) ? 1 : -1]
#else
#define C2H6O_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* --------------------------------------------------------- 强制布局约束 */

/* 基础类型位宽（跨平台前提） */
C2H6O_STATIC_ASSERT(sizeof(uint32_t) == 4, "uint32_t 必须 4 字节");
C2H6O_STATIC_ASSERT(sizeof(uint64_t) == 8, "uint64_t 必须 8 字节");
C2H6O_STATIC_ASSERT(sizeof(uint16_t) == 2, "uint16_t 必须 2 字节");

/* 版本与尺寸常量自洽 */
C2H6O_STATIC_ASSERT(C2H6O_EVENT_VERSION_V1 == 1, "v1 版本号必须为 1");
C2H6O_STATIC_ASSERT(C2H6O_EVENT_VERSION_V2 == 2, "v2 版本号必须为 2");
C2H6O_STATIC_ASSERT(C2H6O_EVENT_SIZE_V1 == 624, "v1 长度必须 624");
C2H6O_STATIC_ASSERT(C2H6O_EVENT_SIZE_V2 == 912, "v2 长度必须 912");
C2H6O_STATIC_ASSERT(C2H6O_EVENT_SIZE == C2H6O_EVENT_SIZE_V2, "当前协议尺寸必须等于 v2");
C2H6O_STATIC_ASSERT(C2H6O_EVENT_SIZE_V2 - C2H6O_EVENT_SIZE_V1 ==
                        C2H6O_CMD_LINE_MAX + C2H6O_CMD_HASH_SIZE,
                    "v2 增量必须等于命令行字段 + 散列字段");

/* 枚举：显式赋值 + 首尾断言，防止有人偷偷插入中间值导致双端错位 */
C2H6O_STATIC_ASSERT(C2H6O_KIND_PROCESS_START == 0, "kind 首值必须为 0");
C2H6O_STATIC_ASSERT(C2H6O_KIND_UNKNOWN == 9, "kind 末值必须为 9");

/* 字段偏移（v1 前缀与 v2 同构，故这些偏移对两版都成立） */
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, magic) == 0, "magic 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, version) == 4, "version 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, size_bytes) == 6, "size_bytes 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, kind) == 8, "kind 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, flags) == 12, "flags 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, seq) == 16, "seq 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, timestamp_100ns) == 24, "timestamp 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, pid) == 32, "pid 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, ppid) == 36, "ppid 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, subject) == 40, "subject 偏移");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, object) == 104, "object 偏移");

/* v2 新字段紧接 v1 末尾 —— 这是"v1 是 v2 前缀"的硬证据 */
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, command_line_digest) == C2H6O_EVENT_SIZE_V1,
                    "command_line_digest 必须紧接 v1 记录末尾（偏移 624）");
C2H6O_STATIC_ASSERT(offsetof(C2H6OEvent, command_line_hash) ==
                        C2H6O_EVENT_SIZE_V1 + C2H6O_CMD_LINE_MAX,
                    "command_line_hash 必须紧跟 digest（偏移 880）");

/* 尺寸 */
C2H6O_STATIC_ASSERT(sizeof(C2H6OEvent) == C2H6O_EVENT_SIZE_V2, "记录尺寸必须 912");
C2H6O_STATIC_ASSERT(sizeof(((C2H6OEvent*)0)->subject) == C2H6O_SUBJECT_MAX, "subject 长度");
C2H6O_STATIC_ASSERT(sizeof(((C2H6OEvent*)0)->object) == C2H6O_OBJECT_MAX, "object 长度");
C2H6O_STATIC_ASSERT(sizeof(((C2H6OEvent*)0)->command_line_digest) == C2H6O_CMD_LINE_MAX,
                    "command_line_digest 长度");
C2H6O_STATIC_ASSERT(sizeof(((C2H6OEvent*)0)->command_line_hash) == C2H6O_CMD_HASH_SIZE,
                    "command_line_hash 长度");

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C2H6O_EVENT_H */
