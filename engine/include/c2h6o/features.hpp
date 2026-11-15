// c2h6o/engine/include/c2h6o/features.hpp
// 特征判定原语：被 score.cpp（打分）与 chain.cpp（阶段映射）共同使用。
// 抽出来的目的：避免"同一判定两处实现"，改一处漏一处——精度问题的根源往往是两份拷贝。
//
// 匹配精度等级（与 docs/feature-precision-audit.md 对应）：
//   精确 / 前缀 / 子串 / 多token组合 / 正则

#pragma once

#include <string>

#include "c2h6o/event.hpp"

namespace c2h6o {

// 是否落在系统敏感目录。
// 匹配方式：**子串**（多标记），已知过宽——见审计表 F-02。
bool is_system_path(const std::string& path);

// 是否构成"破坏恢复能力"（卷影/备份恢复点/引导恢复项）。
// 匹配方式：**精确路径标记 + 多 token 命令组合**，不再接受裸 "backup"/"shadow" 子串。
// 依据：修法 1（收窄特征），见 docs/feature-precision-audit.md F-06。
bool is_recovery_destruction(const Event& e);

// 是否落在"日志/审计文件"位置（弱信号 anti_forensics.log_delete 的判定输入）。
// Windows：*\Windows\System32\winevt\Logs\*.evtx
// POSIX  ：/var/log/*.log
bool is_log_path(const std::string& path);

// file_delete 且目标是日志/审计文件，且不属于"破坏恢复能力"（后者已是 impact）。
bool is_log_delete(const Event& e);

}  // namespace c2h6o
