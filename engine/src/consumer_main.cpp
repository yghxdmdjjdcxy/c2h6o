// c2h6o/engine/src/consumer_main.cpp
// 用户态事件消费端（第 2 层验收工具），协议 v1/v2 双版本。
//
// 帧处理方式：先读 8 字节记录头（magic/version/size），再按**版本对应的长度**读剩余字节。
// 这样 v1（624）与 v2（912）记录可以共存在同一条流里，v2 consumer 向前兼容 v1；
// v1 consumer 遇到 v2 会明确拒绝（unsupported_version），绝不做 624 字节硬切。
//
// 用法：
//   c2h6o-consumer --listen unix:/tmp/c2h6o-events.sock [--protocol v1|v2] [--explain]
//
// 输出最后一行固定为机器可读汇总（测试断言点）：
//   summary valid=N v1=N v2=N bad_magic=N bad_version=N bad_size=N bad_kind=N
//           truncated=N unsupported_version=N cmd_truncated=N
//
// 退出码：0 正常结束（至少解出 1 条有效事件）；3 传输层打开失败；4 传输层读错误。

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <array>
#include <vector>

#include "c2h6o/chain.hpp"
#include "c2h6o/channel.hpp"
#include "c2h6o/event_codec.hpp"
#include "c2h6o/score.hpp"
#include "c2h6o_event.h"   // 仅用于 8 字节头里的常量与长度（-I../driver）

namespace {

struct Counters {
    std::size_t valid{0};
    std::size_t v1_records{0};
    std::size_t v2_records{0};
    std::size_t bad_magic{0};
    std::size_t bad_version{0};
    std::size_t bad_size{0};
    std::size_t bad_kind{0};
    std::size_t truncated{0};
    std::size_t unsupported_version{0};
    std::size_t cmd_truncated{0};
};

enum class Proto { kV2, kV1 };

// 32 字节摘要 → 64 位十六进制（日志/机器断言用）
std::string hex32(const std::array<std::uint8_t, 32>& h) {
    std::string out;
    out.reserve(64);
    char b[3];
    for (std::uint8_t v : h) {
        std::snprintf(b, sizeof(b), "%02x", static_cast<unsigned>(v));
        out.append(b);
    }
    return out;
}

void usage() {
    std::cerr << "usage: c2h6o-consumer --listen unix:<path>|pipe:<name>|fltport:<name>"
                 " [--protocol v1|v2] [--explain]\n";
}

// 读满 need 字节。返回：0=成功，1=EOF（可能不足），2=错误。
int read_exact(c2h6o::Channel* ch, unsigned char* dst, std::size_t need,
               std::size_t* got_total, std::string* err) {
    std::size_t filled = 0;
    *got_total = 0;
    while (filled < need) {
        std::size_t got = 0;
        err->clear();
        if (!ch->recv(dst + filled, need - filled, &got, err)) {
            *got_total = filled;
            return err->empty() ? 1 : 2;
        }
        filled += got;
    }
    *got_total = filled;
    return 0;
}

// 丢弃 n 字节（用于已知长度的坏记录，维持帧对齐）。
int skip_bytes(c2h6o::Channel* ch, std::size_t n) {
    unsigned char tmp[64];
    std::size_t total = 0;
    while (total < n) {
        const std::size_t chunk = (n - total) < sizeof(tmp) ? (n - total) : sizeof(tmp);
        std::string err;
        std::size_t got = 0;
        if (!ch->recv(tmp, chunk, &got, &err)) {
            return err.empty() ? 1 : 2;
        }
        total += got;
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string spec;
    bool explain = false;
    Proto proto = Proto::kV2;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            spec = argv[++i];
        } else if (std::strcmp(argv[i], "--explain") == 0) {
            explain = true;
        } else if (std::strcmp(argv[i], "--protocol") == 0 && i + 1 < argc) {
            const std::string v = argv[++i];
            if (v == "v1") proto = Proto::kV1;
            else if (v == "v2") proto = Proto::kV2;
            else { usage(); return 2; }
        } else {
            usage();
            return 2;
        }
    }
    if (spec.empty()) { usage(); return 2; }

    auto channel = c2h6o::make_channel(spec);
    if (!channel) {
        std::cerr << "unsupported channel spec: " << spec << "\n";
        return 2;
    }
    std::string err;
    if (!channel->open(&err)) {
        std::cerr << "channel open failed: " << err << "\n";
        return 3;
    }

    Counters c;
    std::vector<c2h6o::Event> events;
    unsigned char buf[C2H6O_EVENT_SIZE_V2];   // 按最大版本开缓冲
    bool eof = false;

    while (!eof) {
        // ---- 1) 读 8 字节记录头 ----
        unsigned char hdr[8];
        std::size_t got = 0;
        const int hrc = read_exact(channel.get(), hdr, sizeof(hdr), &got, &err);
        if (hrc == 2) {
            std::cerr << "channel read error: " << err << "\n";
            channel->close();
            return 4;
        }
        if (hrc == 1) {
            if (got > 0) ++c.truncated;   // 连头都不完整
            break;
        }

        std::uint32_t magic = 0;
        std::uint16_t version = 0;
        std::uint16_t size_bytes = 0;
        std::memcpy(&magic, hdr, 4);
        std::memcpy(&version, hdr + 4, 2);
        std::memcpy(&size_bytes, hdr + 6, 2);

        // ---- 2) magic 错误：按声明长度跳过（长度非法则按 v2 长度） ----
        if (magic != C2H6O_EVENT_MAGIC) {
            ++c.bad_magic;
            std::fprintf(stderr, "[reject] bad_magic: 0x%08X（跳过该记录）\n",
                         static_cast<unsigned>(magic));
            const std::size_t skip = (size_bytes == C2H6O_EVENT_SIZE_V1 ||
                                      size_bytes == C2H6O_EVENT_SIZE_V2)
                                         ? static_cast<std::size_t>(size_bytes) - 8
                                         : C2H6O_EVENT_SIZE_V2 - 8;
            const int src = skip_bytes(channel.get(), skip);
            if (src != 0) { if (src == 1) ++c.truncated; else return 4; }
            continue;
        }

        // ---- 3) 版本策略 ----
        if (version == C2H6O_EVENT_VERSION_V2 && proto == Proto::kV1) {
            ++c.unsupported_version;
            std::fprintf(stderr, "[reject] unsupported_version: v1 consumer 拒绝 v2 记录"
                                 "（不做 624 字节硬切）\n");
            const int src = skip_bytes(channel.get(), C2H6O_EVENT_SIZE_V2 - 8);
            if (src != 0) { if (src == 1) ++c.truncated; else return 4; }
            continue;
        }
        if (version != C2H6O_EVENT_VERSION_V1 && version != C2H6O_EVENT_VERSION_V2) {
            ++c.bad_version;
            std::fprintf(stderr, "[reject] bad_version: %u（跳过该记录）\n",
                         static_cast<unsigned>(version));
            const std::size_t skip = (size_bytes == C2H6O_EVENT_SIZE_V1 ||
                                      size_bytes == C2H6O_EVENT_SIZE_V2)
                                         ? static_cast<std::size_t>(size_bytes) - 8
                                         : C2H6O_EVENT_SIZE_V2 - 8;
            const int src = skip_bytes(channel.get(), skip);
            if (src != 0) { if (src == 1) ++c.truncated; else return 4; }
            continue;
        }

        const std::size_t expect =
            (version == C2H6O_EVENT_VERSION_V1) ? C2H6O_EVENT_SIZE_V1 : C2H6O_EVENT_SIZE_V2;
        if (size_bytes != expect) {
            ++c.bad_size;
            std::fprintf(stderr, "[reject] bad_size: size_bytes=%u，version=%u 期望 %zu\n",
                         static_cast<unsigned>(size_bytes), static_cast<unsigned>(version), expect);
            const int src = skip_bytes(channel.get(), expect - 8);
            if (src != 0) { if (src == 1) ++c.truncated; else return 4; }
            continue;
        }

        // ---- 4) 读记录体（头部已读 8 字节） ----
        std::memcpy(buf, hdr, 8);
        std::size_t body_got = 0;
        const int brc = read_exact(channel.get(), buf + 8, expect - 8, &body_got, &err);
        if (brc == 2) {
            std::cerr << "channel read error: " << err << "\n";
            channel->close();
            return 4;
        }
        if (brc == 1) {
            ++c.truncated;
            std::fprintf(stderr, "[reject] truncated: 记录体只收到 %zu/%zu 字节\n",
                         body_got + 8, expect);
            break;
        }

        const auto r = c2h6o::decode_record(buf, expect);
        switch (r.status) {
            case c2h6o::DecodeStatus::kOk:
                ++c.valid;
                if (r.source_version == C2H6O_EVENT_VERSION_V1) ++c.v1_records;
                else ++c.v2_records;
                if (r.event.command_line_truncated) ++c.cmd_truncated;
                events.push_back(r.event);
                break;
            case c2h6o::DecodeStatus::kBadMagic: ++c.bad_magic; break;
            case c2h6o::DecodeStatus::kBadVersion: ++c.bad_version; break;
            case c2h6o::DecodeStatus::kBadSize: ++c.bad_size; break;
            case c2h6o::DecodeStatus::kBadKind: ++c.bad_kind; break;
            case c2h6o::DecodeStatus::kTruncated: ++c.truncated; break;
            case c2h6o::DecodeStatus::kUnsupportedVersion: ++c.unsupported_version; break;
        }
        if (r.status != c2h6o::DecodeStatus::kOk) {
            std::fprintf(stderr, "[reject] %s: %s\n",
                         c2h6o::to_string(r.status), r.why.c_str());
        }
    }
    channel->close();

    std::printf("summary valid=%zu v1=%zu v2=%zu bad_magic=%zu bad_version=%zu bad_size=%zu "
                "bad_kind=%zu truncated=%zu unsupported_version=%zu cmd_truncated=%zu\n",
                c.valid, c.v1_records, c.v2_records, c.bad_magic, c.bad_version, c.bad_size,
                c.bad_kind, c.truncated, c.unsupported_version, c.cmd_truncated);

    if (c.valid == 0) {
        std::printf("no valid events; nothing to analyze\n");
        return 0;
    }

    if (explain) {
        for (const auto& e : events) {
            std::printf("event seq=%llu kind=%d pid=%u subject=%s detail=%.80s%s hash=%s\n",
                        static_cast<unsigned long long>(e.seq),
                        static_cast<int>(e.kind), e.pid, e.subject.c_str(),
                        e.detail.c_str(),
                        e.command_line_truncated ? " [CMD_TRUNCATED]" : "",
                        hex32(e.command_line_hash).c_str());
        }
    }

    c2h6o::EventBatch batch;
    batch.case_id = "channel";
    batch.host = "channel";
    batch.events = std::move(events);

    const auto cands = c2h6o::analyze_candidates(batch);
    int chain_score = 0;
    for (const auto& c : cands) chain_score = std::max(chain_score, c.chain.chain_score);

    const auto sc = c2h6o::score_batch(batch);
    std::printf("feature_score=%d chain_score=%d verdict=%s confidence=%.2f\n",
                sc.score, chain_score, c2h6o::to_string(sc.verdict), sc.confidence);
    for (const auto& h : sc.hits) {
        std::printf("%s %s +%d (%s)%s\n", h.weak ? "  [weak]" : "  hit",
                    h.feature_id.c_str(), h.points, h.rationale.c_str(),
                    h.weak ? "  (不计入 chain_score)" : "");
    }
    std::size_t passed = 0;
    for (std::size_t i = 0; i < cands.size(); ++i) {
        const auto& cd = cands[i];
        if (cd.decision.is_chain) ++passed;
        if (explain) {
            std::printf("cand chain-%zu stages=%zu high=%d chain_score=%d passed=%d rule=%s\n",
                        i, cd.decision.stage_count,
                        cd.decision.has_high_suspicion ? 1 : 0, cd.decision.chain_score,
                        cd.decision.is_chain ? 1 : 0, cd.decision.rule.c_str());
        }
    }
    std::printf("chains=%zu/%zu\n", passed, cands.size());
    return 0;
}
