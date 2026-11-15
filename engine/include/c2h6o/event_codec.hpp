// c2h6o/engine/include/c2h6o/event_codec.hpp
// 定长记录 → 内部 Event 的解码与校验（协议 v1/v2 双版本）。
// 所有拒绝路径返回状态码，不抛异常、不崩溃——通道边界上输入不可信。

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "c2h6o/event.hpp"

namespace c2h6o {

enum class DecodeStatus {
    kOk = 0,
    kBadMagic,
    kBadVersion,          // 版本号不在 1/2 之内
    kBadSize,             // size_bytes 与版本对应的长度不一致
    kBadKind,             // 越界的事件类型
    kTruncated,           // 记录不足（流末尾残片）
    kUnsupportedVersion   // 本 consumer 明确拒绝的版本（v1 consumer 收到 v2）
};

const char* to_string(DecodeStatus s) noexcept;

struct DecodeResult {
    DecodeStatus status{DecodeStatus::kOk};
    Event event;
    std::uint16_t source_version{0};   // 1 或 2，便于统计与审计
    std::string why;                    // 人可读拒绝原因
};

// 解码一条完整记录。len 必须与记录头声明的版本长度一致：
//   version=1 → 624 字节；version=2 → 912 字节。
DecodeResult decode_record(const void* buf, std::size_t len);

// v2（生产协议）编码：detail → command_line_digest[256]，超长置 CMD_TRUNCATED。
std::string encode_record(const Event& e);

// v1（调试回放兼容）编码：无命令行摘要，长度 624。
std::string encode_record_v1(const Event& e);

}  // namespace c2h6o
