/* scanner/include/scan_types.h
 * 扫描请求与结果的归一化类型。纯 C 接口，便于被 C/C++/Rust 绑定。
 * 本文件不包含任何 ClamAV 头，也不发起网络或文件系统调用。
 */
#ifndef C2H6O_SCAN_TYPES_H
#define C2H6O_SCAN_TYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    C2H6O_SCAN_CLEAN = 0,
    C2H6O_SCAN_MALICIOUS = 1,
    C2H6O_SCAN_ERROR = 2,
    C2H6O_SCAN_TIMEOUT = 3
} c2h6o_scan_status;

typedef struct {
    const char* path;         /* 待扫描路径（调用方持有内存） */
    uint64_t max_bytes;       /* 超过则拒绝扫描，避免拖垮引擎；0 表示使用默认 */
    uint32_t timeout_ms;      /* 单对象扫描超时；0 表示使用默认 */
    int follow_symlinks;      /* 是否跟随符号链接（默认 0） */
} c2h6o_scan_request;

typedef struct {
    c2h6o_scan_status status;
    const char* signature;    /* 命中签名名；未命中为 NULL */
    const char* engine_ver;   /* 引擎/库版本，便于结果可追溯 */
    uint32_t elapsed_ms;
} c2h6o_scan_result;

/* 后端抽象：由部署方提供实现（clamd 客户端或 libclamav 直连）。 */
typedef struct c2h6o_clamav_adapter {
    void* ctx;
    /* 返回 0 表示调用成功（结果写入 out）；非 0 表示适配器级错误。 */
    int (*scan)(void* ctx, const c2h6o_scan_request* req, c2h6o_scan_result* out);
    void (*destroy)(void* ctx);
} c2h6o_clamav_adapter;

#ifdef __cplusplus
}
#endif

#endif /* C2H6O_SCAN_TYPES_H */
