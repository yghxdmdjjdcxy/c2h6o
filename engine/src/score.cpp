// c2h6o/engine/src/score.cpp
// 启发式评分的参考实现。
// 注意：这是**可解释的规则加权**，不是 ML 模型；每个分值都能回溯到具体特征。

#include "c2h6o/score.hpp"

#include <algorithm>
#include <cmath>

#include "c2h6o/features.hpp"

namespace c2h6o {
namespace {

// 特征判定已抽到 features.cpp（score 与 chain 共用一份，避免两处实现漂移）。

void add_hit(std::vector<FeatureHit>& hits, const std::string& id,
             const std::string& why, int points, bool weak = false) {
    hits.push_back(FeatureHit{id, why, points, weak});
}

}  // namespace

const char* to_string(Verdict v) noexcept {
    switch (v) {
        case Verdict::kBenign: return "benign";
        case Verdict::kSuspicious: return "suspicious";
        case Verdict::kMalicious: return "malicious";
        default: return "unknown";
    }
}

ScoreResult score_batch(const EventBatch& batch, const ScoreConfig& cfg) {
    ScoreResult result;
    if (batch.events.empty()) {
        result.verdict = Verdict::kUnknown;
        result.confidence = 0.0;
        return result;
    }

    // 统计命中次数（每个特征最多计一次，避免刷分）。
    std::size_t n_unsigned = 0;
    std::size_t n_syswrite = 0;
    std::size_t n_net = 0;
    std::size_t n_svc = 0;
    std::size_t n_priv = 0;
    std::size_t n_shadowdel = 0;
    std::size_t n_logdel = 0;

    for (const auto& e : batch.events) {
        if (e.unsigned_image) ++n_unsigned;
        if (e.kind == EventKind::kFileWrite && is_system_path(e.object)) ++n_syswrite;
        if (e.kind == EventKind::kNetworkConnect) ++n_net;
        if (e.kind == EventKind::kServiceInstall) ++n_svc;
        if (e.kind == EventKind::kPrivilegeChange) ++n_priv;
        // 修法 1：只有真正破坏恢复能力的形态才计分（卷影/恢复点/引导恢复项），
        // 不再接受裸 "backup"/"shadow" 路径子串——见 docs/feature-precision-audit.md F-06。
        if (is_recovery_destruction(e)) ++n_shadowdel;
        // 弱信号：删日志/审计文件。普通删除仍是 unknown 阶段，这里只是提分。
        if (is_log_delete(e)) ++n_logdel;
    }

    int sum = 0;
    // 强特征 6 个 + 弱特征 1 个；置信度只用于展示，不参与判定。
    std::size_t feature_count = 7;

    if (n_unsigned > 0) {
        add_hit(result.hits, "unsigned.image", "存在未签名映像加载",
                cfg.unsigned_image_points);
        sum += cfg.unsigned_image_points;
    }
    if (n_syswrite > 0) {
        add_hit(result.hits, "write.system_path", "向系统敏感目录写入",
                cfg.system_path_write_points);
        sum += cfg.system_path_write_points;
    }
    if (n_net > 0) {
        add_hit(result.hits, "net.egress", "存在出站连接行为", cfg.network_egress_points);
        sum += cfg.network_egress_points;
    }
    if (n_svc > 0) {
        add_hit(result.hits, "persist.service", "安装服务/启动项（持久化迹象）",
                cfg.service_install_points);
        sum += cfg.service_install_points;
    }
    if (n_priv > 0) {
        add_hit(result.hits, "priv.change", "权限变更行为", cfg.privilege_change_points);
        sum += cfg.privilege_change_points;
    }
    if (n_shadowdel > 0) {
        add_hit(result.hits, "impact.shadow_copy", "删除卷影/备份（破坏恢复能力）",
                cfg.delete_shadow_copy_points);
        sum += cfg.delete_shadow_copy_points;
    }
    if (n_logdel > 0) {
        add_hit(result.hits, "anti_forensics.log_delete",
                "删除日志/审计文件（弱信号，不计阶段）", cfg.log_delete_points,
                true);
        sum += cfg.log_delete_points;
    }

    result.score = std::min(100, sum);
    result.confidence = static_cast<double>(result.hits.size()) / static_cast<double>(feature_count);

    if (result.score >= cfg.malicious_at_or_above) {
        result.verdict = Verdict::kMalicious;
    } else if (result.score >= cfg.benign_below) {
        result.verdict = Verdict::kSuspicious;
    } else {
        result.verdict = Verdict::kBenign;
    }
    return result;
}

}  // namespace c2h6o
