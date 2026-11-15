/* driver/c2h6o_interface.h
 * 接口契约头（Interface Contract）。
 *
 * 设计约束（重要）：
 *  - 本头**不包含任何 WDK 头**（fltKernel.h / ntddk.h 等），因此可在 Linux 上编译与评审。
 *  - 内核侧的 WDK 类型不在这里出现；跨边界只传 POD（定长整型 + 定长数组）。
 *  - 本头定义的是"内核 → 用户态"的事件契约，与 engine/include/c2h6o/event.hpp 对齐。
 *
 * 这是设计稿：仅声明形状，不实现行为。
 */
#ifndef C2H6O_INTERFACE_H
#define C2H6O_INTERFACE_H

#include <stdint.h>

#include "c2h6o_event.h"   /* 唯一 ABI 定义：C2H6OEvent + 编译期布局断言 */

#ifdef __cplusplus
extern "C" {
#endif

/* 事件类型别名：布局与取值唯一来源是 c2h6o_event.h 的 C2H6OEventKind，
 * 此处保留 c2h6o_* 旧名供既有代码/文档使用，避免两套枚举各自漂移。 */
#define C2H6O_EV_PROCESS_START   C2H6O_KIND_PROCESS_START
#define C2H6O_EV_PROCESS_EXIT    C2H6O_KIND_PROCESS_EXIT
#define C2H6O_EV_FILE_WRITE      C2H6O_KIND_FILE_WRITE
#define C2H6O_EV_FILE_DELETE     C2H6O_KIND_FILE_DELETE
#define C2H6O_EV_REGISTRY_WRITE  C2H6O_KIND_REGISTRY_WRITE
#define C2H6O_EV_NETWORK_CONNECT C2H6O_KIND_NETWORK_CONNECT
#define C2H6O_EV_IMAGE_LOAD      C2H6O_KIND_IMAGE_LOAD
#define C2H6O_EV_PRIVILEGE_CHANGE C2H6O_KIND_PRIVILEGE_CHANGE
#define C2H6O_EV_SERVICE_INSTALL C2H6O_KIND_SERVICE_INSTALL
#define C2H6O_EV_UNKNOWN         C2H6O_KIND_UNKNOWN

#define C2H6O_PATH_MAX C2H6O_OBJECT_MAX   /* 与 Windows 长路径上限对齐 */
#define C2H6O_NAME_MAX C2H6O_SUBJECT_MAX

/* 一条事件记录：定长、无指针、无变长字段 —— 可直接映射到共享内存环。
 * 布局见 c2h6o_event.h（magic/version/size 头 + 载荷）。 */
typedef C2H6OEvent c2h6o_event;

/* 事件丢弃计数（背压证据）：内核侧缓冲满时递增，用户态据此判断证据完整性。 */
typedef struct {
    uint64_t dropped_total;
    uint64_t emitted_total;
    uint32_t ring_capacity;
} c2h6o_stats;

/* ---- 回调原型（内核侧实现，用户态 consumer 侧对齐）---- */

/* 开流：consumer 注册时调用一次。返回 0 表示接受。 */
typedef int (*c2h6o_open_fn)(void* consumer_ctx);

/* 取批：从环里取最多 max_events 条；返回实际条数（0 表示暂无）。 */
typedef uint32_t (*c2h6o_drain_fn)(void* consumer_ctx, c2h6o_event* out, uint32_t max_events);

/* 取统计。返回 0 表示成功。 */
typedef int (*c2h6o_stats_fn)(void* consumer_ctx, c2h6o_stats* out);

/* 关流：consumer 退出或卸载前调用。 */
typedef void (*c2h6o_close_fn)(void* consumer_ctx);

/* 用户态 consumer 向内核注册时提交的 vtable。 */
typedef struct {
    void* ctx;
    c2h6o_open_fn open;
    c2h6o_drain_fn drain;
    c2h6o_stats_fn stats;
    c2h6o_close_fn close;
} c2h6o_consumer_vtable;

/* 通信端口名：仅供参考，最终名由 Windows 侧按部署规范确定。 */
#define C2H6O_PORT_NAME "\\C2H6OEventPort"

#ifdef __cplusplus
}
#endif

#endif /* C2H6O_INTERFACE_H */
