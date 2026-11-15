// c2h6o/engine/src/event_codec.cpp
// v1/v2 双版本编解码实现。POD 定义唯一来源是 driver/c2h6o_event.h。

#include "c2h6o/event_codec.hpp"

#include <cstdio>
#include <cstring>

#include "c2h6o_event.h"      // 来自 -I../driver，唯一 ABI 定义
#include "c2h6o_sha256.h"     // 协议 v2：command_line_hash 计算

namespace c2h6o {

const char* to_string(DecodeStatus s) noexcept {
    switch (s) {
        case DecodeStatus::kOk: return "ok";
        case DecodeStatus::kBadMagic: return "bad_magic";
        case DecodeStatus::kBadVersion: return "bad_version";
        case DecodeStatus::kBadSize: return "bad_size";
        case DecodeStatus::kBadKind: return "bad_kind";
        case DecodeStatus::kTruncated: return "truncated";
        case DecodeStatus::kUnsupportedVersion: return "unsupported_version";
        default: return "unknown";
    }
}

namespace {

EventKind kind_from_wire(std::uint32_t v) {
    switch (v) {
        case C2H6O_KIND_PROCESS_START: return EventKind::kProcessStart;
        case C2H6O_KIND_PROCESS_EXIT: return EventKind::kProcessExit;
        case C2H6O_KIND_FILE_WRITE: return EventKind::kFileWrite;
        case C2H6O_KIND_FILE_DELETE: return EventKind::kFileDelete;
        case C2H6O_KIND_REGISTRY_WRITE: return EventKind::kRegistryWrite;
        case C2H6O_KIND_NETWORK_CONNECT: return EventKind::kNetworkConnect;
        case C2H6O_KIND_IMAGE_LOAD: return EventKind::kImageLoad;
        case C2H6O_KIND_PRIVILEGE_CHANGE: return EventKind::kPrivilegeChange;
        case C2H6O_KIND_SERVICE_INSTALL: return EventKind::kServiceInstall;
        case C2H6O_KIND_UNKNOWN: return EventKind::kUnknown;
        default: return EventKind::kUnknown;   // 调用方先做范围校验
    }
}

std::uint32_t kind_to_wire(EventKind k) {
    switch (k) {
        case EventKind::kProcessStart: return C2H6O_KIND_PROCESS_START;
        case EventKind::kProcessExit: return C2H6O_KIND_PROCESS_EXIT;
        case EventKind::kFileWrite: return C2H6O_KIND_FILE_WRITE;
        case EventKind::kFileDelete: return C2H6O_KIND_FILE_DELETE;
        case EventKind::kRegistryWrite: return C2H6O_KIND_REGISTRY_WRITE;
        case EventKind::kNetworkConnect: return C2H6O_KIND_NETWORK_CONNECT;
        case EventKind::kImageLoad: return C2H6O_KIND_IMAGE_LOAD;
        case EventKind::kPrivilegeChange: return C2H6O_KIND_PRIVILEGE_CHANGE;
        case EventKind::kServiceInstall: return C2H6O_KIND_SERVICE_INSTALL;
        default: return C2H6O_KIND_UNKNOWN;
    }
}

void copy_out(char* dst, std::size_t cap, const std::string& src) {
    const std::size_t n = src.size() < cap - 1 ? src.size() : cap - 1;
    std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

std::string copy_in(const char* src, std::size_t cap) {
    std::size_t n = 0;
    while (n < cap && src[n] != '\0') ++n;
    return std::string(src, n);
}

void fill_common_prefix(C2H6OEvent* pod, const Event& e, std::uint32_t flags) {
    pod->magic = C2H6O_EVENT_MAGIC;
    pod->kind = kind_to_wire(e.kind);
    pod->flags = flags;
    pod->seq = e.seq;
    pod->timestamp_100ns = e.timestamp_ms * 10000u;
    pod->pid = e.pid;
    pod->ppid = e.ppid;
    copy_out(pod->subject, sizeof(pod->subject), e.subject);
    copy_out(pod->object, sizeof(pod->object), e.object);
}

}  // namespace

DecodeResult decode_record(const void* buf, std::size_t len) {
    DecodeResult r;
    if (len < 8) {
        r.status = DecodeStatus::kTruncated;
        r.why = "shorter than 8-byte record header (" + std::to_string(len) + ")";
        return r;
    }

    std::uint32_t magic = 0;
    std::uint16_t version = 0;
    std::uint16_t size_bytes = 0;
    std::memcpy(&magic, buf, 4);
    std::memcpy(&version, static_cast<const unsigned char*>(buf) + 4, 2);
    std::memcpy(&size_bytes, static_cast<const unsigned char*>(buf) + 6, 2);
    r.source_version = version;

    if (magic != C2H6O_EVENT_MAGIC) {
        r.status = DecodeStatus::kBadMagic;
        char tmp[64];
        std::snprintf(tmp, sizeof(tmp), "magic=0x%08X, want 0x%08X",
                      static_cast<unsigned>(magic), static_cast<unsigned>(C2H6O_EVENT_MAGIC));
        r.why = tmp;
        return r;
    }

    std::size_t expect_len = 0;
    if (version == C2H6O_EVENT_VERSION_V1) {
        expect_len = C2H6O_EVENT_SIZE_V1;
    } else if (version == C2H6O_EVENT_VERSION_V2) {
        expect_len = C2H6O_EVENT_SIZE_V2;
    } else {
        r.status = DecodeStatus::kBadVersion;
        r.why = "version=" + std::to_string(version) + ", want 1 or 2";
        return r;
    }
    if (len < expect_len) {
        r.status = DecodeStatus::kTruncated;
        r.why = "record shorter than version length (" + std::to_string(len) + " < " +
                std::to_string(expect_len) + ")";
        return r;
    }
    if (len != expect_len) {
        r.status = DecodeStatus::kBadSize;
        r.why = "record len=" + std::to_string(len) + ", version expects " +
                std::to_string(expect_len);
        return r;
    }
    if (size_bytes != expect_len) {
        r.status = DecodeStatus::kBadSize;
        r.why = "size_bytes=" + std::to_string(size_bytes) + ", version expects " +
                std::to_string(expect_len);
        return r;
    }

    C2H6OEvent pod;
    std::memset(&pod, 0, sizeof(pod));
    // v1 记录是 v2 的前缀，只拷前 624 字节；剩余字段保持 0/空。
    std::memcpy(&pod, buf, expect_len);

    if (pod.kind > C2H6O_KIND_MAX) {
        r.status = DecodeStatus::kBadKind;
        r.why = "kind=" + std::to_string(pod.kind) + " out of range";
        return r;
    }

    r.status = DecodeStatus::kOk;
    r.event.seq = pod.seq;
    r.event.timestamp_ms = pod.timestamp_100ns / 10000u;  // 100ns → ms
    r.event.pid = pod.pid;
    r.event.ppid = pod.ppid;
    r.event.kind = kind_from_wire(pod.kind);
    r.event.subject = copy_in(pod.subject, sizeof(pod.subject));
    r.event.object = copy_in(pod.object, sizeof(pod.object));
    r.event.unsigned_image = (pod.flags & C2H6O_FLAG_UNSIGNED_IMAGE) != 0;
    r.event.command_line_truncated = (pod.flags & C2H6O_FLAG_CMD_TRUNCATED) != 0;
    if (version == C2H6O_EVENT_VERSION_V2) {
        r.event.detail = copy_in(pod.command_line_digest, sizeof(pod.command_line_digest));
        // hash 是 OPAQUE 字节，不做字符校验；v1 记录该字段不存在（保持全 0）
        std::memcpy(r.event.command_line_hash.data(), pod.command_line_hash,
                    r.event.command_line_hash.size());
    } else {
        r.event.detail.clear();                    // v1 无命令行：明确为空，不猜测
        r.event.command_line_truncated = false;    // v1 从不说"被截断"
    }
    return r;
}

std::string encode_record(const Event& e) {
    C2H6OEvent pod;
    std::memset(&pod, 0, sizeof(pod));
    std::uint32_t flags = e.unsigned_image ? C2H6O_FLAG_UNSIGNED_IMAGE : 0u;
    const bool will_truncate = e.detail.size() > (C2H6O_CMD_LINE_MAX - 1);
    if (will_truncate || e.command_line_truncated) flags |= C2H6O_FLAG_CMD_TRUNCATED;

    fill_common_prefix(&pod, e, flags);
    pod.version = static_cast<std::uint16_t>(C2H6O_EVENT_VERSION_V2);
    pod.size_bytes = static_cast<std::uint16_t>(C2H6O_EVENT_SIZE_V2);
    copy_out(pod.command_line_digest, sizeof(pod.command_line_digest), e.detail);
    // 对**全文**算 hash：调用方须在 detail 被截断前传入完整命令行；
    // 若传入的已是截断文本，这里只能对截断文本负责（驱动侧必须传全长）。
    c2h6o_sha256(e.detail.empty() ? NULL : e.detail.data(), e.detail.size(),
                 pod.command_line_hash);

    std::string out(sizeof(pod), '\0');
    std::memcpy(&out[0], &pod, sizeof(pod));
    return out;
}

std::string encode_record_v1(const Event& e) {
    C2H6OEvent pod;
    std::memset(&pod, 0, sizeof(pod));
    fill_common_prefix(&pod, e, e.unsigned_image ? C2H6O_FLAG_UNSIGNED_IMAGE : 0u);
    pod.version = static_cast<std::uint16_t>(C2H6O_EVENT_VERSION_V1);
    pod.size_bytes = static_cast<std::uint16_t>(C2H6O_EVENT_SIZE_V1);
    // 命令行不进 v1：结构上前缀到此为止。

    std::string out(C2H6O_EVENT_SIZE_V1, '\0');
    std::memcpy(&out[0], &pod, C2H6O_EVENT_SIZE_V1);
    return out;
}

}  // namespace c2h6o
