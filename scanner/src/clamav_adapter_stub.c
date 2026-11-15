/* scanner/src/clamav_adapter_stub.c
 * 占位适配器：**不联网、不调用 clamd、不读文件内容**。
 * 目的只是让上层调度代码可以链接与单测，真实实现由部署方替换。
 */

#include "scan_types.h"

#include <string.h>

static int stub_scan(void* ctx, const c2h6o_scan_request* req, c2h6o_scan_result* out) {
    (void)ctx;
    if (req == NULL || out == NULL) return -1;

    memset(out, 0, sizeof(*out));
    /* 明确返回 ERROR 而不是伪报 CLEAN：宁可报"未知"，也不给假的"干净"结论。 */
    out->status = C2H6O_SCAN_ERROR;
    out->signature = NULL;
    out->engine_ver = "stub/not-implemented";
    out->elapsed_ms = 0;
    return 0;
}

static void stub_destroy(void* ctx) { (void)ctx; }

/* 工厂：调用方拿到后需在使用结束时调用 destroy。 */
c2h6o_clamav_adapter c2h6o_make_stub_adapter(void) {
    c2h6o_clamav_adapter a;
    a.ctx = NULL;
    a.scan = stub_scan;
    a.destroy = stub_destroy;
    return a;
}
