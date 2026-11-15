// C2H6O / engine-win / hello.cpp
// 用途：交叉编译链路的最小验证入口（not a product component）。
// 运行环境：外部 Windows x64 测试机。
// 约束：不访问网络、不写注册表、不请求任何特权，仅打印一行文本后退出。

#include <cstdio>
#include <cstdint>

int main() {
    std::printf("C2H6O engine-win hello: toolchain OK\n");
    std::printf("pointer size = %zu bytes\n", sizeof(void*));
    return 0;
}
