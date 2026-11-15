/* c2h6o/driver/c2h6o_sha256.h
 *
 * 极简 SHA-256（FIPS 180-4），用于 v2 协议的 command_line_hash。
 * 为什么自带实现：内核侧不能依赖 OpenSSL/CNG 之外的运行时；这里的版本纯 C、
 * 无分配、无全局状态，Linux/mingw/WDK 都能直接编。
 *
 * 注意：这不是密码学安全边界（不做 HMAC、不抗长度扩展），只是**摘要/关联**用途。
 */

#ifndef C2H6O_SHA256_H
#define C2H6O_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 计算 data[0..len) 的 SHA-256，写入 out[32]。允许 data=NULL 且 len==0。
 *
 * ⚠️ IRQL 约束（Windows 内核）：
 *   - 仅允许在 **PASSIVE_LEVEL / APC_LEVEL** 调用。
 *   - **禁止在 DISPATCH_LEVEL 及更高 IRQL 调用**：本实现没有做分页锁定/非分页保证，
 *     也不保证在任意 IRQL 下的可重入性；在文件系统 pre/post 回调里就地算 hash 是错误用法。
 *   - 高 IRQL 回调必须把"命令行 + 待填事件"投递到 PASSIVE_LEVEL work item，
 *     在 worker 里计算并把 hash 写回事件，再发送。
 *
 * 栈使用（不含调用方缓冲；数字来自 GCC 11.4 x86-64 `-O2 -fstack-usage` 实测，
 * MSVC/WDK 下必须用 /STACK 报告或反汇编复测，不能直接套用）：
 *   - c2h6o_sha256 栈帧 240 字节（h[8] 32 + tail[128] + 指针/长度/位计数）；
 *   - compress() 栈帧 384 字节（w[64] 256 + 8 个工作变量 + 循环索引）；
 *   - 最大调用深度 2，**峰值约 624 字节**（240 + 384，未计调用开销）；
 *     无递归、无动态分配、无分页访问。
 *   - 若未来需要 IRQL-safe 版本，必须重写为"无分页访问 + 固定小栈"，
 *     当前版本不满足该要求（不要靠改注释冒充满足）。
 */
void c2h6o_sha256(const void* data, size_t len, unsigned char out[32]);

#ifdef __cplusplus
}
#endif

#endif /* C2H6O_SHA256_H */
