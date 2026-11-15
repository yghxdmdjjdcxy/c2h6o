// c2h6o/engine/include/c2h6o/score.hpp
// 启发式评分：把事件映射为加权特征，汇总为 0..100 的风险分与等级。
// 纯函数式设计（输入 -> 输出），无全局状态，便于单元测试与复现。

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "c2h6o/event.hpp"

namespace c2h6o {

// 风险等级。
enum class Verdict : std::uint8_t {
    kBenign = 0,
    kSuspicious,
    kMalicious,
    kUnknown
};

const char* to_string(Verdict v) noexcept;

// 单条特征命中记录（用于解释"为什么给这个分"）。
// 【单位约定】全部用**原始分**（整数 0..100），不再混用 0..1 权重：
//   原始分相加 → 最终判定阈值（30/70/40）直接比；
//   归一化只发生在"展示百分比/置信度"一处，不参与任何判定。
struct FeatureHit {
    std::string feature_id;   // 稳定标识，便于规则版本追踪
    std::string rationale;    // 人类可读理由
    int points{0};            // 该特征贡献的原始分（例如 +30）
    bool weak{false};         // 弱信号：只提分，不产阶段、不参与链判定
};

// 评分结果。
struct ScoreResult {
    int score{0};             // 原始分合计，0..100
    Verdict verdict{Verdict::kUnknown};
    double confidence{0.0};   // 0..1，仅用于展示（命中特征数 / 有效特征总数）
    std::vector<FeatureHit> hits;
};

// 评分器配置：阈值与分值是**原始分**，可外部注入，避免硬编码在业务逻辑里。
struct ScoreConfig {
    int benign_below{30};          // < 30 判良性
    int malicious_at_or_above{70}; // >= 70 判恶意
    int unsigned_image_points{25};
    int system_path_write_points{20};
    int network_egress_points{15};
    int service_install_points{20};
    int privilege_change_points{10};
    int delete_shadow_copy_points{30};
    // 弱信号：删日志/审计文件。+5 只提高"可疑"倾向，不产生阶段，也不参与链判定。
    int log_delete_points{5};
};

// 对单个事件批次打分。
ScoreResult score_batch(const EventBatch& batch, const ScoreConfig& cfg = ScoreConfig{});

}  // namespace c2h6o
