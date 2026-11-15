// c2h6o/engine/include/c2h6o/chain.hpp
// 攻击链关联与判定：把离散事件按 (pid, 时间窗) 归并为候选链，再按三条件规则判定是否成链。
// 仅做关联、评分与判定，不做任何主动处置。

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "c2h6o/event.hpp"
#include "c2h6o/score.hpp"

namespace c2h6o {

// 攻击链阶段（粗粒度，对齐常见 kill-chain 表述，但不做教条映射）。
enum class Stage : std::uint8_t {
    kInitialAccess = 0,
    kExecution,
    kPersistence,
    kPrivilegeEscalation,
    kDefenseEvasion,
    kCredentialAccess,
    kDiscovery,
    kLateralMovement,
    kCollection,
    kExfiltration,
    kImpact,
    kUnknown
};

const char* to_string(Stage s) noexcept;
std::string stage_name(Stage s);

// 高可疑阶段集合：execution / collection / discovery 不算。
// 依据：这三类在正常软件中高频出现（启动、写文件、枚举），单独出现无判别力。
bool is_high_suspicion_stage(Stage s) noexcept;

// 链上的一个节点。
struct ChainNode {
    Stage stage{Stage::kUnknown};
    std::uint32_t pid{0};
    std::uint64_t first_seen_ms{0};
    std::uint64_t last_seen_ms{0};
    std::vector<std::uint64_t> event_seqs; // 该节点聚合的事件序号
    std::string summary;                   // 一句话可读摘要
};

// 一条候选/成立攻击链。
struct AttackChain {
    std::string chain_id;
    std::uint32_t root_pid{0};
    std::vector<ChainNode> nodes;
    double span_ms{0.0};   // 首末节点时间跨度
    int chain_score{0};   // 链内事件子集的**原始分**（不含 weak；条件 3 的输入）
};

// 关联与判定参数。
struct ChainConfig {
    std::uint64_t window_ms{5 * 60 * 1000}; // 同一 pid 事件的归并窗口（默认 5 分钟）
    std::size_t min_nodes{2};                // 少于该节点数不生成候选（单阶段不构成链）
    std::size_t min_stages{3};               // 基础条件 1：阶段数下限
    int min_chain_score{40};                 // 基础条件 3：链总原始分下限
};

// 判定结论（可解释）。
// 单个事件 → 阶段映射（--explain 与审计用；判定逻辑内部也用它）。
// 返回 kUnknown 表示该事件不进入链（例如普通文件删除、进程退出）。
Stage stage_of_event(const Event& e);

struct ChainDecision {
    bool is_chain{false};
    std::size_t stage_count{0};
    bool has_high_suspicion{false};
    bool has_impact{false};
    bool has_defense_evasion{false};
    bool has_persistence{false};
    int chain_score{0};
    // 通过：base / exception.impact / exception.de
    // 拒绝：reject:stages=2<3,chain_score=30<40,no_high_suspicion
    std::string rule;
};

struct ChainCandidate {
    AttackChain chain;
    ChainDecision decision;
};

// 全量候选 + 判定（供回归测试与人工复核）。
std::vector<ChainCandidate> analyze_candidates(const EventBatch& batch,
                                              const ChainConfig& cfg = ChainConfig{},
                                              const ScoreConfig& score_cfg = ScoreConfig{});

// 仅返回判定成立的链（默认给上层的接口）。
std::vector<AttackChain> correlate(const EventBatch& batch,
                                  const ChainConfig& cfg = ChainConfig{},
                                  const ScoreConfig& score_cfg = ScoreConfig{});

}  // namespace c2h6o
