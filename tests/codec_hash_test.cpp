// c2h6o/tests/codec_hash_test.cpp
// 协议 v2 编解码的 hash 路径测试（补 event_pipeline 的 Python 侧只覆盖"解码"的缺口）：
//   1) encode_record 对**全文**算 hash，未截断时也保留
//   2) 截断时 digest 取前 255 字节、置 CMD_TRUNCATED、hash 仍是全文摘要
//   3) v1 编码不产生 hash / detail（解码端全 0）
// 编译：g++ -std=c++17 -Iinclude -Idriver tests/codec_hash_test.cpp \
//        build/event_codec.o build/c2h6o_sha256.o -o /tmp/codec_hash_test

#include <array>
#include <cstdio>
#include <cstring>
#include <string>

#include "c2h6o/event_codec.hpp"
#include "c2h6o_sha256.h"
#include "c2h6o_event.h"

namespace {

std::string hex32(const std::array<std::uint8_t, 32>& h) {
    std::string out;
    char b[3];
    for (std::uint8_t v : h) {
        std::snprintf(b, sizeof(b), "%02x", static_cast<unsigned>(v));
        out.append(b);
    }
    return out;
}

c2h6o::Event base_event(const char* detail) {
    c2h6o::Event e;
    e.seq = 1;
    e.timestamp_ms = 10;
    e.pid = 1234;
    e.kind = c2h6o::EventKind::kProcessStart;
    e.subject = "codec-test.exe";
    e.object = "C:\\Windows\\System32\\cmd.exe";
    e.detail = detail;
    return e;
}

}  // namespace

int main() {
    int fails = 0;

    // 1) 未截断：hash 必须等于已知向量，长度必须是 912
    {
        const auto e = base_event("abc");
        const std::string rec = c2h6o::encode_record(e);
        if (rec.size() != C2H6O_EVENT_SIZE_V2) {
            std::printf("FAIL: encoded size=%zu, want %u\n", rec.size(), C2H6O_EVENT_SIZE_V2);
            ++fails;
        }
        const auto r = c2h6o::decode_record(rec.data(), rec.size());
        const std::string got = hex32(r.event.command_line_hash);
        const std::string want =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        if (r.status != c2h6o::DecodeStatus::kOk || r.event.detail != "abc" || got != want) {
            std::printf("FAIL: short cmd decode: status=%s detail=%s hash=%s\n",
                        c2h6o::to_string(r.status), r.event.detail.c_str(), got.c_str());
            ++fails;
        } else {
            std::printf("PASS: 未截断 hash=%s（已知向量）\n", got.c_str());
        }
    }

    // 2) 截断：digest 前 255，flag=true，hash 对全文而非前缀
    {
        const std::string full(300, 'A');
        const auto e = base_event(full.c_str());
        const std::string rec = c2h6o::encode_record(e);
        const auto r = c2h6o::decode_record(rec.data(), rec.size());
        if (r.status != c2h6o::DecodeStatus::kOk || !r.event.command_line_truncated ||
            r.event.detail.size() != 255) {
            std::printf("FAIL: truncation flags/digest len=%zu\n", r.event.detail.size());
            ++fails;
        }
        unsigned char full_hash[32], prefix_hash[32];
        c2h6o_sha256(full.data(), full.size(), full_hash);
        c2h6o_sha256(full.data(), 255, prefix_hash);
        const std::string got = hex32(r.event.command_line_hash);
        std::array<std::uint8_t, 32> fh{}, ph{};
        std::memcpy(fh.data(), full_hash, 32);
        std::memcpy(ph.data(), prefix_hash, 32);
        if (got != hex32(fh)) {
            std::printf("FAIL: 截断记录 hash 不是全文 SHA-256\n");
            ++fails;
        }
        if (got == hex32(ph)) {
            std::printf("FAIL: hash 只覆盖前 255 字节\n");
            ++fails;
        }
        if (r.event.detail != full.substr(0, 255)) {
            std::printf("FAIL: digest 不是前 255 字节\n");
            ++fails;
        }
        if (r.event.detail == full.substr(0, 255)) {
            std::printf("PASS: 截断 hash 指向全文，digest=255B\n");
        }
    }

    // 3) v1：无 hash、无 detail
    {
        const auto e = base_event("vssadmin delete shadows");
        const std::string rec = c2h6o::encode_record_v1(e);
        const auto r = c2h6o::decode_record(rec.data(), rec.size());
        bool zeros = true;
        for (auto b : r.event.command_line_hash) zeros = zeros && (b == 0);
        if (rec.size() != C2H6O_EVENT_SIZE_V1 || r.event.detail != "" || !zeros) {
            std::printf("FAIL: v1 size=%zu detail=%s hash_zero=%d\n", rec.size(),
                        r.event.detail.c_str(), zeros ? 1 : 0);
            ++fails;
        } else {
            std::printf("PASS: v1 无 hash/detail（624 字节）\n");
        }
    }

    if (fails == 0) {
        std::printf("codec_hash_test: PASS\n");
        return 0;
    }
    std::printf("codec_hash_test: FAIL (%d)\n", fails);
    return 1;
}
