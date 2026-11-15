// c2h6o/engine/win/main_win.cpp
// Windows 侧入口：与 Linux CLI 共用 score/chain 实现，仅换输入/输出适配层。
// 交叉编译：x86_64-w64-mingw32-g++ -std=c++17 -static
// 运行要求：仅在**外部 Windows 测试机**上运行；本文件不含任何提权、注入、驱动加载代码。

#include "c2h6o/chain.hpp"
#include "c2h6o/score.hpp"

#include <cstdio>
#include <string>

// 注意：mingw 下用 wmain 需 -municode；为降低构建复杂度，此处使用标准 main。
int main(int argc, char** argv) {
    (void)argc;
    (void)argv;

    // 占位：真实实现将读取 --events <path> 指定的 JSONL 并调用 score_batch / correlate。
    c2h6o::EventBatch batch;
    batch.case_id = "win-cli";
    batch.host = "windows-testbed";

    const auto sc = c2h6o::score_batch(batch);
    std::printf("[c2h6o win] events=%zu feature_score=%d chain_score=0 verdict=%s\n",
                batch.size(), sc.score, c2h6o::to_string(sc.verdict));
    std::printf("[c2h6o win] skeleton only — analysis pipeline not wired yet\n");
    return 0;
}
