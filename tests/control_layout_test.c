/* tests/control_layout_test.c — 控制消息 ABI 布局检查（Linux 可编译） */
#include <stddef.h>
#include <stdio.h>
#include "c2h6o_control.h"

int main(void) {
    printf("control_size=%zu path_offset=%zu hash_offset=%zu\n",
           sizeof(C2H6OControlMessage),
           offsetof(C2H6OControlMessage, path),
           offsetof(C2H6OControlMessage, sha256));
    if (sizeof(C2H6OControlMessage) != C2H6O_CONTROL_SIZE) return 1;
    if (offsetof(C2H6OControlMessage, path) != 32) return 2;
    if (offsetof(C2H6OControlMessage, sha256) != 552) return 3;
    return 0;
}
