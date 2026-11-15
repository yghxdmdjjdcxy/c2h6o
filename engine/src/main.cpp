// c2h6o/engine/src/main.cpp
// Linux 侧 CLI 入口：读取事件批次（JSONL），输出评分与攻击链（文本）。
// 出于安全设计，本入口**只读文件、只写 stdout**，不做任何网络或系统调用。

#include "c2h6o/chain.hpp"
#include "c2h6o/score.hpp"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

namespace {

// 极简 JSONL 解析：只为示例跑通，不追求 RFC 完备性。
// 每行形如：{"seq":1,"ts":100,"pid":42,"kind":"file_write","subject":"a.exe","object":"C:\\Windows\\System32\\x.dll","unsigned":false}
// 【格式边界】JSONL 仅用于调试、回归与人工构造样例；生产路径是定长二进制事件（POD），
// 字段布局由 driver/c2h6o_interface.h 定义，理由见 docs/event-format.md。
// 说明：仅处理 \\ 与 \" 两种转义——Windows 路径高频出现，必须还原，否则路径匹配全废。
//      该 unescape() **仅服务于调试格式**；二进制生产路径无此步骤（POD 不存在转义）。
std::string unescape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size() && (s[i + 1] == '\\' || s[i + 1] == '"')) {
            out.push_back(s[++i]);
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

bool parse_line(const std::string& line, c2h6o::Event& e) {
    auto num = [&](const char* key) -> double {
        std::string k = std::string("\"") + key + "\":";
        std::size_t p = line.find(k);
        if (p == std::string::npos) return 0;
        p += k.size();
        return std::strtod(line.c_str() + p, nullptr);
    };
    auto str = [&](const char* key) -> std::string {
        std::string k = std::string("\"") + key + "\":\"";
        std::size_t p = line.find(k);
        if (p == std::string::npos) return {};
        p += k.size();
        std::size_t q = line.find('"', p);
        if (q == std::string::npos) return {};
        return unescape(line.substr(p, q - p));
    };

    e.seq = static_cast<std::uint64_t>(num("seq"));
    e.timestamp_ms = static_cast<std::uint64_t>(num("ts"));
    e.pid = static_cast<std::uint32_t>(num("pid"));
    e.ppid = static_cast<std::uint32_t>(num("ppid"));
    e.subject = str("subject");
    e.object = str("object");
    // detail：命令行/说明性文本。vssadmin delete shadows 这类"破坏恢复能力"的命令
    // 只能通过 detail 识别，因此调试格式必须解析它（见 docs/event-format.md）。
    e.detail = str("detail");
    e.unsigned_image = line.find("\"unsigned\":true") != std::string::npos;

    const std::string kind = str("kind");
    if (kind == "process_start") e.kind = c2h6o::EventKind::kProcessStart;
    else if (kind == "process_exit") e.kind = c2h6o::EventKind::kProcessExit;
    else if (kind == "file_write") e.kind = c2h6o::EventKind::kFileWrite;
    else if (kind == "file_delete") e.kind = c2h6o::EventKind::kFileDelete;
    else if (kind == "registry_write") e.kind = c2h6o::EventKind::kRegistryWrite;
    else if (kind == "network_connect") e.kind = c2h6o::EventKind::kNetworkConnect;
    else if (kind == "image_load") e.kind = c2h6o::EventKind::kImageLoad;
    else if (kind == "privilege_change") e.kind = c2h6o::EventKind::kPrivilegeChange;
    else if (kind == "service_install") e.kind = c2h6o::EventKind::kServiceInstall;
    else e.kind = c2h6o::EventKind::kUnknown;
    return e.seq != 0;
}

// 事件类型的人可读名（--explain 逐事件列表用）
std::string kind_name(c2h6o::EventKind k) {
    switch (k) {
        case c2h6o::EventKind::kProcessStart: return "process_start";
        case c2h6o::EventKind::kProcessExit: return "process_exit";
        case c2h6o::EventKind::kFileWrite: return "file_write";
        case c2h6o::EventKind::kFileDelete: return "file_delete";
        case c2h6o::EventKind::kRegistryWrite: return "registry_write";
        case c2h6o::EventKind::kNetworkConnect: return "network_connect";
        case c2h6o::EventKind::kImageLoad: return "image_load";
        case c2h6o::EventKind::kPrivilegeChange: return "privilege_change";
        case c2h6o::EventKind::kServiceInstall: return "service_install";
        default: return "unknown";
    }
}

}  // namespace

int main(int argc, char** argv) {
    bool explain = false;
    std::string path;

    if (argc >= 2 && std::string(argv[1]) == "--explain") {
        explain = true;
        if (argc < 3) {
            std::cerr << "usage: c2h6o-engine [--explain] <events.jsonl|->\n";
            return 2;
        }
        path = argv[2];
    } else if (argc >= 2) {
        path = argv[1];
    } else {
        std::cerr << "usage: c2h6o-engine [--explain] <events.jsonl|->\n";
        return 2;
    }

    c2h6o::EventBatch batch;
    batch.case_id = "cli";
    batch.host = "local";

    // 输入：路径为 "-" 表示从 stdin 读（便于管道自测）。
    std::ifstream infile;
    std::istream* in = &std::cin;
    if (path != "-") {
        infile.open(path);
        if (!infile) {
            std::cerr << "cannot open: " << path << "\n";
            return 3;
        }
        in = &infile;
    }

    std::string line;
    std::size_t lineno = 0;
    while (std::getline(*in, line)) {
        ++lineno;
        if (line.empty() || line[0] == '#') continue;
        c2h6o::Event e;
        if (!parse_line(line, e)) {
            std::cerr << "[warn] line " << lineno << " unparsable, skipped\n";
            continue;
        }
        batch.events.push_back(e);
    }

    // 先算候选链，才能同时输出 batch 的 feature_score 与候选链的最高 chain_score。
    const auto cands = c2h6o::analyze_candidates(batch);
    int chain_score = 0;
    for (const auto& c : cands) chain_score = std::max(chain_score, c.chain.chain_score);

    const auto sc = c2h6o::score_batch(batch);
    std::cout << "== score ==\n"
              << "events=" << batch.size() << "\n"
              << "feature_score=" << sc.score << "  chain_score=" << chain_score
              << "  verdict=" << c2h6o::to_string(sc.verdict)
              << "  confidence=" << sc.confidence << "\n";
    for (const auto& h : sc.hits) {
        // 弱信号显式标记：只影响"可疑"倾向，不产阶段、不参与链判定
        std::cout << (h.weak ? "  [weak] " : "  hit ") << h.feature_id
                  << "  +" << h.points << "  (" << h.rationale << ")"
                  << (h.weak ? "  (不计入 chain_score)" : "") << "\n";
    }

    // --explain：逐事件列出 kind → 阶段 映射，并统计未入链事件数。
    // unmapped_events 只增加可见性，不改变任何判定逻辑。
    if (explain) {
        std::size_t unmapped = 0;
        std::cout << "== events ==\n";
        for (const auto& e : batch.events) {
            const auto st = c2h6o::stage_of_event(e);
            const bool is_unmapped = (st == c2h6o::Stage::kUnknown);
            if (is_unmapped) ++unmapped;
            std::cout << "seq=" << e.seq
                      << " kind=" << kind_name(e.kind)
                      << " stage=" << c2h6o::to_string(st)
                      << " subject=" << e.subject
                      << " object=" << e.object;
            if (is_unmapped) std::cout << "  [未入链]";
            std::cout << "\n";
        }
        std::cout << "unmapped_events=" << unmapped << "\n";
    }

    // --explain：把全部候选与判定依据打出来（回归测试与人工复核用）。
    if (explain) {
        std::size_t passed = 0;
        for (const auto& c : cands) {
            if (c.decision.is_chain) ++passed;
        }
        std::cout << "== decision ==\n"
                  << "candidates=" << cands.size() << " passed=" << passed << "\n";
        for (const auto& c : cands) {
            const auto& d = c.decision;
            std::cout << "cand " << c.chain.chain_id
                      << " stages=" << d.stage_count
                      << " high=" << (d.has_high_suspicion ? "true" : "false")
                      << " chain_score=" << d.chain_score
                      << " passed=" << (d.is_chain ? "true" : "false")
                      << " rule=" << d.rule << "\n";
        }
    }

    std::cout << "== chains ==\n";
    std::size_t emitted = 0;
    for (const auto& c : cands) {
        if (!c.decision.is_chain) continue;
        ++emitted;
        std::cout << c.chain.chain_id << "  root_pid=" << c.chain.root_pid
                  << "  nodes=" << c.chain.nodes.size()
                  << "  chain_score=" << c.chain.chain_score
                  << "  span=" << c.chain.span_ms << "ms"
                  << "  rule=" << c.decision.rule << "\n";
        for (const auto& n : c.chain.nodes) std::cout << "  - " << n.summary << "\n";
    }
    if (emitted == 0) {
        std::cout << "(none: 未形成可解释的多阶段行为)\n";
    }
    return 0;
}
