/* c2h6o/driver/c2h6o_control.h
 *
 * 用户态 -> 内核的策略控制消息。与 c2h6o_event.h 一样，只传 POD。
 *
 * 传输：用户态通过 FilterSendMessage 发到 \C2H6OEventPort；
 * 内核 C2H6OMessage 校验 magic/version/size 后执行。
 *
 * 重要约束：
 *   - 这是"策略下发"，不是"事件上报"；不要复用 C2H6OEvent 布局。
 *   - path 是驱动事件里看到的 UTF-8 规范化路径（\Device\HarddiskVolumeX\...）。
 *   - 控制消息不携带指针，服务重启后可以重新下发。
 */

#ifndef C2H6O_CONTROL_H
#define C2H6O_CONTROL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define C2H6O_CONTROL_MAGIC 0x43324837u /* 'C''2''H''7' */
#define C2H6O_CONTROL_VERSION 1u
#define C2H6O_CONTROL_PATH_MAX 520u
#define C2H6O_CONTROL_HASH_SIZE 32u

/* 控制消息总长度：584 字节（8 字节头 + 544 字节载荷 + 32 字节哈希） */
#define C2H6O_CONTROL_SIZE 584u

typedef enum C2H6OControlCommand {
    C2H6O_CONTROL_PING        = 1,
    C2H6O_CONTROL_SET_MODE    = 2,
    C2H6O_CONTROL_ALLOW_PATH  = 3,
    C2H6O_CONTROL_DENY_PATH   = 4,
    C2H6O_CONTROL_REVOKE_PATH = 5,
    C2H6O_CONTROL_CLEAR       = 6
} C2H6OControlCommand;

/* SET_MODE 的 mode 取值 */
#define C2H6O_MODE_AUDIT 0u
#define C2H6O_MODE_BLOCK 1u

#pragma pack(push, 8)
typedef struct C2H6OControlMessage {
    uint32_t magic;       /* C2H6O_CONTROL_MAGIC */
    uint16_t version;     /* C2H6O_CONTROL_VERSION */
    uint16_t size_bytes;  /* C2H6O_CONTROL_SIZE */
    uint32_t command;     /* C2H6OControlCommand */
    uint32_t mode;        /* SET_MODE 使用：C2H6O_MODE_* */
    uint64_t request_id;  /* 服务侧请求关联号，驱动原样记录 */
    uint32_t ttl_seconds; /* ALLOW_PATH 的缓存 TTL；0 = 直到 revoke/unload */
    uint32_t reserved;    /* 必须为 0 */
    char path[C2H6O_CONTROL_PATH_MAX]; /* NUL 结尾 */
    unsigned char sha256[C2H6O_CONTROL_HASH_SIZE]; /* 可选，当前按路径匹配 */
} C2H6OControlMessage;
#pragma pack(pop)

#if defined(__cplusplus)
static_assert(sizeof(C2H6OControlMessage) == C2H6O_CONTROL_SIZE,
              "C2H6OControlMessage 必须为 584 字节");
static_assert(offsetof(C2H6OControlMessage, path) == 32,
              "path 必须从偏移 32 开始");
static_assert(offsetof(C2H6OControlMessage, sha256) == 552,
              "sha256 必须从偏移 552 开始");
#elif defined(_MSC_VER)
typedef char c2h6o_control_size_check[(sizeof(C2H6OControlMessage) == C2H6O_CONTROL_SIZE) ? 1 : -1];
typedef char c2h6o_control_path_check[(offsetof(C2H6OControlMessage, path) == 32) ? 1 : -1];
typedef char c2h6o_control_hash_check[(offsetof(C2H6OControlMessage, sha256) == 552) ? 1 : -1];
#else
_Static_assert(sizeof(C2H6OControlMessage) == C2H6O_CONTROL_SIZE,
               "C2H6OControlMessage 必须为 584 字节");
_Static_assert(offsetof(C2H6OControlMessage, path) == 32,
               "path 必须从偏移 32 开始");
_Static_assert(offsetof(C2H6OControlMessage, sha256) == 552,
               "sha256 必须从偏移 552 开始");
#endif

#ifdef __cplusplus
}
#endif

#endif /* C2H6O_CONTROL_H */
