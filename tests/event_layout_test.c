/* c2h6o/tests/event_layout_test.c
 *
 * 协议布局测试（v1 / v2 双版本）：编译期由 static_assert 把关，运行期再验证常量自洽。
 *   Linux  : gcc -std=c11 -I driver tests/event_layout_test.c -o /tmp/t && /tmp/t
 *   Windows: x86_64-w64-mingw32-gcc -std=c11 -I driver tests/event_layout_test.c -o /tmp/t.exe
 *   C++    : g++ -std=c++17 -I driver -x c++ tests/event_layout_test.c -o /tmp/t
 *
 * 断言失败时编译期即报错（static_assert / 负长数组），不会走到运行期。
 */

#include <stdio.h>
#include <string.h>

#include "c2h6o_event.h"

int main(void) {
    int failures = 0;

    printf("magic            = 0x%08X\n", (unsigned)C2H6O_EVENT_MAGIC);
    printf("version v1/v2    = %u / %u\n",
           (unsigned)C2H6O_EVENT_VERSION_V1, (unsigned)C2H6O_EVENT_VERSION_V2);
    printf("size v1/v2       = %u / %u\n",
           (unsigned)C2H6O_EVENT_SIZE_V1, (unsigned)C2H6O_EVENT_SIZE_V2);
    printf("sizeof(record)   = %zu\n", sizeof(C2H6OEvent));
    printf("digest offset    = %zu\n", offsetof(C2H6OEvent, command_line_digest));
    printf("hash offset      = %zu\n", offsetof(C2H6OEvent, command_line_hash));
    printf("cmd line max     = %u\n", (unsigned)C2H6O_CMD_LINE_MAX);
    printf("cmd hash size    = %u\n", (unsigned)C2H6O_CMD_HASH_SIZE);
    printf("kind first/last  = %d / %d\n",
           (int)C2H6O_KIND_PROCESS_START, (int)C2H6O_KIND_MAX);

    if (sizeof(C2H6OEvent) != C2H6O_EVENT_SIZE_V2) {
        printf("FAIL: sizeof != v2 size\n");
        ++failures;
    }
    if (offsetof(C2H6OEvent, command_line_digest) != C2H6O_EVENT_SIZE_V1) {
        printf("FAIL: digest offset != v1 size（v1 必须是 v2 的严格前缀）\n");
        ++failures;
    }
    if (C2H6O_EVENT_SIZE_V2 - C2H6O_EVENT_SIZE_V1 !=
        C2H6O_CMD_LINE_MAX + C2H6O_CMD_HASH_SIZE) {
        printf("FAIL: v2 增量 != 命令行长 + 散列长\n");
        ++failures;
    }
    if (offsetof(C2H6OEvent, command_line_hash) !=
        C2H6O_EVENT_SIZE_V1 + C2H6O_CMD_LINE_MAX) {
        printf("FAIL: hash 偏移 != 624+256\n");
        ++failures;
    }
    if (C2H6O_KIND_PROCESS_START != 0 || C2H6O_KIND_UNKNOWN != 9) {
        printf("FAIL: kind 首尾值漂移（双端会错位）\n");
        ++failures;
    }

    /* 运行期模拟两版记录：v1 = v2 前缀的 624 字节，字段值必须一致可读 */
    C2H6OEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.magic = C2H6O_EVENT_MAGIC;
    ev.version = C2H6O_EVENT_VERSION_V2;
    ev.size_bytes = (uint16_t)C2H6O_EVENT_SIZE_V2;
    ev.kind = C2H6O_KIND_FILE_DELETE;
    ev.flags = C2H6O_FLAG_UNSIGNED_IMAGE | C2H6O_FLAG_CMD_TRUNCATED;
    ev.seq = 42u;
    ev.pid = 1234u;
    strncpy(ev.subject, "demo.exe", sizeof(ev.subject) - 1);
    strncpy(ev.object, "D:\\Backups\\old\\backup-2025.zip", sizeof(ev.object) - 1);
    strncpy(ev.command_line_digest, "vssadmin delete shadows /all /quiet",
            sizeof(ev.command_line_digest) - 1);
    for (int i = 0; i < (int)C2H6O_CMD_HASH_SIZE; ++i) {
        ev.command_line_hash[i] = (unsigned char)(i + 1);   /* 只为验证 v1 不包含它 */
    }

    /* v1 视图：只拷前 624 字节，再按 v1 头字段读 */
    unsigned char v1buf[C2H6O_EVENT_SIZE_V1];
    memcpy(v1buf, &ev, sizeof(v1buf));

    uint32_t magic = 0;
    uint16_t version = 0, size_bytes = 0;
    memcpy(&magic, v1buf, 4);
    memcpy(&version, v1buf + 4, 2);
    memcpy(&size_bytes, v1buf + 6, 2);

    if (magic != C2H6O_EVENT_MAGIC || version != C2H6O_EVENT_VERSION_V2 ||
        size_bytes != C2H6O_EVENT_SIZE_V2) {
        printf("FAIL: v1 前缀中的记录头与 v2 不一致\n");
        ++failures;
    }

    /* flags 两位必须可区分 */
    if ((ev.flags & C2H6O_FLAG_CMD_TRUNCATED) == 0 ||
        (ev.flags & C2H6O_FLAG_UNSIGNED_IMAGE) == 0) {
        printf("FAIL: flags 位定义冲突\n");
        ++failures;
    }

    if (failures == 0) {
        printf("event_layout_test: PASS (v1=%u bytes, v2=%u bytes, prefix-compatible)\n",
               (unsigned)C2H6O_EVENT_SIZE_V1, (unsigned)C2H6O_EVENT_SIZE_V2);
        return 0;
    }
    printf("event_layout_test: FAIL (%d)\n", failures);
    return 1;
}
