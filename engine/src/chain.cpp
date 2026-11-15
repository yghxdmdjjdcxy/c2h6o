// c2h6o/engine/src/chain.cpp
// 攻击链关联与判定的参考实现。
//
// 判定规则（三条件同时满足才成链）：
//   1) 阶段数 >= min_stages(3)
//   2) 至少 1 个高可疑阶段（persistence / privilege_escalation / defense_evasion /
//      impact / exfiltration / lateral_movement）
//   3) 链总原始分 >= min_chain_score(40)
//
// 例外（防假阴性，仅在基础规则不满足时启用）：
//   E1) 含 impact 且阶段数 >= 2       —— 单独的 impact 本身就是强信号
//   E2) 含 defense_evasion + persistence 且阶段数 >= min_stages
//        —— 该组合是典型持久化恶意软件模式
//
// 为什么 exception 放在 base 之后：例外是兜底，不应掩盖更严格的判定依据；
// 先判 base 可让日志显示更可解释的来源。

#include "c2h6o/chain.hpp"

#include <algorithm>
#include <map>
#include <sstream>
#include <unordered_map>

#include "c2h6o/features.hpp"

namespace c2h6o {
namespace {

Stage stage_of(const Event& e) {
    switch (e.kind) {
        // 破坏恢复能力的命令（vssadmin/wmic/bcdedit 等）本身就是 impact 动作。
        // 若无此映射，命令行形态只会加特征分而不会产生 impact 阶段，
        // exception.impact 永远够不到——见 docs/feature-precision-audit.md F-06。
        case EventKind::kProcessStart:
            return is_recovery_destruction(e) ? Stage::kImpact : Stage::kExecution;
        case EventKind::kServiceInstall: return Stage::kPersistence;
        case EventKind::kPrivilegeChange: return Stage::kPrivilegeEscalation;
        case EventKind::kImageLoad: return e.unsigned_image ? Stage::kDefenseEvasion : Stage::kDiscovery;
        case EventKind::kRegistryWrite: return Stage::kPersistence;
        case EventKind::kNetworkConnect: return Stage::kExfiltration;
        case EventKind::kFileWrite: return Stage::kCollection;
        // 普通文件删除不再直接当 impact（修法 1）。良性备份轮转删除约 0 判别力，
        // 统一降为 unknown，不计入阶段数也不触发 exception.impact。
        case EventKind::kFileDelete:
            return is_recovery_destruction(e) ? Stage::kImpact : Stage::kUnknown;
        default: return Stage::kUnknown;
    }
}

std::string summarize(const ChainNode& n) {
    std::ostringstream os;
    os << to_string(n.stage) << " pid=" << n.pid
       << " events=" << n.event_seqs.size()
       << " span=" << (n.last_seen_ms - n.first_seen_ms) << "ms";
    return os.str();
}

// 判定单条候选链。
ChainDecision evaluate(const AttackChain& chain, const ChainConfig& cfg) {
    ChainDecision d;
    d.stage_count = chain.nodes.size();
    d.chain_score = chain.chain_score;

    for (const auto& n : chain.nodes) {
        if (n.stage == Stage::kImpact) d.has_impact = true;
        if (n.stage == Stage::kDefenseEvasion) d.has_defense_evasion = true;
        if (n.stage == Stage::kPersistence) d.has_persistence = true;
        if (is_high_suspicion_stage(n.stage)) d.has_high_suspicion = true;
    }

    const bool ok_stages = d.stage_count >= cfg.min_stages;
    const bool ok_score = d.chain_score >= cfg.min_chain_score;

    // 基础规则优先：满足则记为 base。
    if (ok_stages && d.has_high_suspicion && ok_score) {
        d.is_chain = true;
        d.rule = "base";
        return d;
    }

    // 例外 E1：impact 本身即强信号，阶段数门槛降到 2（分数条件一并豁免）。
    if (d.has_impact && d.stage_count >= 2) {
        d.is_chain = true;
        d.rule = "exception.impact";
        return d;
    }

    // 例外 E2：defense_evasion + persistence 组合，阶段数仍需 >= min_stages（豁免分数）。
    if (d.has_defense_evasion && d.has_persistence && d.stage_count >= cfg.min_stages) {
        d.is_chain = true;
        d.rule = "exception.de";
        return d;
    }

    // 拒绝：把失败的每个条件都写出来，便于归因。
    std::ostringstream why;
    why << "reject:";
    bool first = true;
    auto sep = [&]() {
        if (!first) why << ",";
        first = false;
    };
    if (!ok_stages) {
        sep();
        why << "stages=" << d.stage_count << "<" << cfg.min_stages;
    }
    if (!d.has_high_suspicion) {
        sep();
        why << "no_high_suspicion";
    }
    if (!ok_score) {
        sep();
        why << "chain_score=" << d.chain_score << "<" << cfg.min_chain_score;
    }
    d.rule = why.str();
    return d;
}

}  // namespace

// 公开包装：判定内部用匿名空间的 stage_of，外部（--explain/审计）用本函数。
Stage stage_of_event(const Event& e) { return stage_of(e); }

const char* to_string(Stage s) noexcept {
    switch (s) {
        case Stage::kInitialAccess: return "initial_access";
        case Stage::kExecution: return "execution";
        case Stage::kPersistence: return "persistence";
        case Stage::kPrivilegeEscalation: return "privilege_escalation";
        case Stage::kDefenseEvasion: return "defense_evasion";
        case Stage::kCredentialAccess: return "credential_access";
        case Stage::kDiscovery: return "discovery";
        case Stage::kLateralMovement: return "lateral_movement";
        case Stage::kCollection: return "collection";
        case Stage::kExfiltration: return "exfiltration";
        case Stage::kImpact: return "impact";
        default: return "unknown";
    }
}

std::string stage_name(Stage s) { return std::string(to_string(s)); }

bool is_high_suspicion_stage(Stage s) noexcept {
    switch (s) {
        case Stage::kPersistence:
        case Stage::kPrivilegeEscalation:
        case Stage::kDefenseEvasion:
        case Stage::kImpact:
        case Stage::kExfiltration:
        case Stage::kLateralMovement:
            return true;
        default:
            return false;
    }
}

std::vector<ChainCandidate> analyze_candidates(const EventBatch& batch,
                                              const ChainConfig& cfg,
                                              const ScoreConfig& score_cfg) {
    std::vector<ChainCandidate> out;
    if (batch.events.empty()) return out;

    // 序号 -> 事件，供"链内事件子集"重新算分。
    std::unordered_map<std::uint64_t, const Event*> by_seq;
    for (const auto& e : batch.events) by_seq[e.seq] = &e;

    // 1) 按 pid 分组，组内按时间排序。
    std::map<std::uint32_t, std::vector<Event>> by_pid;
    for (const auto& e : batch.events) by_pid[e.pid].push_back(e);

    for (auto& kv : by_pid) {
        auto& evs = kv.second;
        std::stable_sort(evs.begin(), evs.end(), [](const Event& a, const Event& b) {
            return a.timestamp_ms < b.timestamp_ms;
        });

        // 2) 时间窗切分。
        std::vector<std::vector<Event>> windows;
        std::uint64_t win_start = evs.front().timestamp_ms;
        windows.emplace_back();
        for (const auto& e : evs) {
            if (e.timestamp_ms - win_start > cfg.window_ms) {
                windows.emplace_back();
                win_start = e.timestamp_ms;
            }
            windows.back().push_back(e);
        }

        // 3) 每个窗口内按阶段聚合为节点。
        for (auto& w : windows) {
            if (w.size() < cfg.min_nodes) continue;

            std::vector<ChainNode> nodes;
            for (const auto& e : w) {
                Stage st = stage_of(e);
                // 无阶段含义的事件（如 process_exit）不参与成链，避免污染节点数与跨度。
                if (st == Stage::kUnknown) continue;
                bool merged = false;
                for (auto& n : nodes) {
                    if (n.stage == st) {
                        n.event_seqs.push_back(e.seq);
                        n.last_seen_ms = std::max(n.last_seen_ms, e.timestamp_ms);
                        merged = true;
                        break;
                    }
                }
                if (!merged) {
                    ChainNode n;
                    n.stage = st;
                    n.pid = e.pid;
                    n.first_seen_ms = e.timestamp_ms;
                    n.last_seen_ms = e.timestamp_ms;
                    n.event_seqs.push_back(e.seq);
                    nodes.push_back(n);
                }
            }

            if (nodes.size() < cfg.min_nodes) continue;

            AttackChain chain;
            chain.root_pid = kv.first;
            std::ostringstream id;
            id << "chain-" << kv.first << "-" << w.front().timestamp_ms;
            chain.chain_id = id.str();
            chain.span_ms = static_cast<double>(w.back().timestamp_ms - w.front().timestamp_ms);
            for (auto& n : nodes) n.summary = summarize(n);

            // 4) 用"链内事件子集"重算特征分——分数条件必须针对这条链，而不是整批。
            EventBatch subset;
            subset.case_id = batch.case_id;
            subset.host = batch.host;
            for (const auto& n : nodes) {
                for (std::uint64_t s : n.event_seqs) {
                    auto it = by_seq.find(s);
                    if (it != by_seq.end()) subset.events.push_back(*it->second);
                }
            }
            const auto sc = score_batch(subset, score_cfg);
            // 弱信号（如 anti_forensics.log_delete）只用于"可疑"提示，
            // **不参与链判定**：这里显式剔除，避免 +5 把 35 分链推过 40。
            int strong_score = 0;
            for (const auto& h : sc.hits) {
                if (!h.weak) strong_score += h.points;
            }
            chain.chain_score = strong_score;

            chain.nodes = std::move(nodes);

            ChainCandidate cand;
            cand.chain = std::move(chain);
            cand.decision = evaluate(cand.chain, cfg);
            out.push_back(std::move(cand));
        }
    }

    // 按跨度降序，让"最长链"排在前面。
    std::sort(out.begin(), out.end(), [](const ChainCandidate& a, const ChainCandidate& b) {
        return a.chain.span_ms > b.chain.span_ms;
    });
    return out;
}

std::vector<AttackChain> correlate(const EventBatch& batch, const ChainConfig& cfg,
                                  const ScoreConfig& score_cfg) {
    std::vector<AttackChain> chains;
    for (auto& c : analyze_candidates(batch, cfg, score_cfg)) {
        if (c.decision.is_chain) chains.push_back(c.chain);
    }
    return chains;
}

}  // namespace c2h6o
